'''
A vault whose filesystem takes names that differ in case alone for one (tests/folding.py): what a version held when it was the newest it holds for good, whatever the
monitored folder does with such names, and the newest holds what the monitored folder holds, but for each name left out beside another, which a line of the log names. After each
backup every version is read twice, as a person reads it who lists its folders, and as the commands do, and held against what it read as it was committed.
'''
import contextlib
import errno
import functools
import itertools
import os
import re
import shutil
import stat
import subprocess
import sys
import threading
import unicodedata
from collections import Counter, OrderedDict
from types import SimpleNamespace

import pytest

import reverberator as rv
from tests import crash_batches, crash_child, version_view_ground_truth as view_truth
from tests.crash_batches import attempt_events
from tests.crash_child import CHILD_ANSWER_SECONDS, in_child, run_do_backup
from tests.folding import MODES, SHARES, by_accents, by_case, by_case_and_accents, by_lower_case, Folding
from tests.harness import compare_folders, listed_folder, ended_copies, seed_monitor, wants_of_the_batches
from tests.test_inner_mounts import _fake_disk, _real_table
from tests.test_job_path_changed import release_0564
from tests.test_long_links import refuse_copies
from tests.vaults import version_name

pytestmark = pytest.mark.unit

# the line of a name left out: its path, the name, and the one the vault holds in its place
LEFT_OUT = re.compile("NOT BACKED UP: (.*): the vault's filesystem takes two names for one: (.*) beside (.*?)(?: \\(they differ in how an accent is written\\))?; the vault keeps what it holds of it, and this version adds nothing of it; "
	"renamed, or on a vault whose filesystem tells the two apart, it is backed up at its next change or the next full comparison")


@pytest.fixture(params=MODES)
def mode(request):
	return request.param


class Vault:
	'''
	The vault of job on such a filesystem, with the monitored folder too where whole says so, or with 'monitored' that folder alone, and what every version read as it was committed. out is {a name of the monitored folder left out: the
	one the vault holds in its place}, as the test says it, or as one_of() finds it.
	'''

	def __init__(self, job, monkeypatch, mode: str, tree: dict, one_name=by_case, whole: bool = False, out: dict = {}, skipped=(), **options):
		self.job, self.monkeypatch, self.first, self.folder_times, self.two, self.older, self.cut = job, monkeypatch, {}, True, False, set(), False
		self.seen, self.lines_seen, self.foreign = None, 0, False
		self.options = {'keep_n_versions': 0, 'only_sync_attributes': False, **options}
		self.folding = Folding(monkeypatch, os.path.realpath({False: job.vault, True: job.root, 'monitored': job.monitor}[whole]), mode, one_name)
		self.out, self.skipped, self.said, self.lines, log, tee = {}, skipped, [], [], rv.job_log, rv.backuperTeeLogToTl
		def marked(name, text):
			# (the marker for the rest is a count, and names none)
			if not re.search('^NOT BACKED UP: [0-9,]+ more entr', text):
				self.said.append(text)
			return log(name, text)
		monkeypatch.setattr(rv, 'job_log', marked)
		def told(path, message, **kwargs):
			# past the first 20 of a cause an entry's line is in the log file alone
			(self.said if message.startswith('NOT BACKED UP: ') else self.lines).append(message)
			tee(path, message, **kwargs)
		monkeypatch.setattr(rv, 'backuperTeeLogToTl', told)
		self.write(tree)
		self.backup(out=out)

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

	def chmod(self, rel: str, mode: int) -> None:
		os.chmod(os.path.join(self.job.monitor, rel), mode)

	def attempt(self, *events) -> bool:
		'''A batch of events, each (event, rel, the rel moved from where it is a move), a folder's rel ending with /; with none, the full comparison of a start.'''
		if not events:
			return run_do_backup(self.job, OrderedDict(), self.options)
		return attempt_events(self.job, [(rel.endswith('/'), event, rel.rstrip('/'), source[0].rstrip('/') if source else None) for event, rel, *source in events], **self.options)

	def backup(self, *events, out=None, told=None) -> None:
		'''attempt(), which must commit, and what it leaves (judged()). told: the names left out that the batch has a line for: at a start and with one_of() each, else none, where it is not said.'''
		self.said.clear()
		assert self.attempt(*events) is True
		self.judged(out, told if told is not None or not events or callable(out) else ())

	def scanned(self, *folders, out=None) -> None:
		'''backup() of what a comparison of these folders finds, as the backuper hands on a batch of scans, which names no place that it touched.'''
		self.said.clear()
		entries = OrderedDict()
		info, manifest, whole = compare_folders(self.job, entries, [os.path.join(self.job.monitor, folder) for folder in folders])
		# (its caller's to close, as the backuper does, where the attempt fails)
		with contextlib.closing(manifest):
			assert not whole and run_do_backup(self.job, entries, self.options, vaultInfo=info, manifest=manifest) is True
		self.judged(out, None if callable(out) else ())

	def judged(self, out, told) -> None:
		'''Each version as it was, the newest right, and a line for each name of told, None each one left out. Given out, that is what is left out from then on.'''
		if not self.foreign:
			self.look()
		if callable(out):
			out = out(self)
		self.out = self.out if out is None else out
		if not self.two:
			self.right()
			self.list_names_as_the_version_does()
			assert self.told() == {name: self.out[name] for name in (self.out if told is None else told)}
		self.seen, self.lines_seen = self.versions()[-1], len(self.lines)

	def told(self) -> dict:
		'''{a name left out: the one held in its place} of the last batch's lines, each once.'''
		found = {}
		for line in self.said:
			path, name, held = LEFT_OUT.fullmatch(line).groups()
			assert name not in found and path == os.path.join(self.job.monitor, name)
			# two names that a screen shows alike are said to differ in an accent's writing
			assert ('how an accent is written)' in line) is (unicodedata.normalize('NFC', name) == unicodedata.normalize('NFC', held)), line
			found[name] = held
		return found

	@contextlib.contextmanager
	def older_release(self, release=None):
		'''
		As a release before the names were told apart: two names over one entry, each with a row. release: that release's own program, else this one, told that the vault tells the cases apart. A release's own
		program takes entries out of the version before, so no version is held against what it read before that release ran.
		'''
		opened, was, self.foreign = rv.VaultManifest._open, self.two, release is not None
		def blind(manifest):
			opened(manifest)
			manifest._folds = False
		with self.monkeypatch.context() as patched:
			if release is None:
				patched.setattr(rv.VaultManifest, '_open', blind)
			else:
				patched.setattr(release, 'rename_exchange', rv.rename_exchange)
				patched.setattr(release, 'LIBC_STATX', None)
				for module in (crash_batches, crash_child):
					patched.setattr(module, 'rv', release)
			self.two = True
			yield
			self.older.update(self.versions())
		self.two = was
		if release is not None:
			self.foreign = False
			self.first.clear()

	def versions(self) -> list:
		return sorted(filter(rv.is_version_folder_name, os.listdir(self.job.job_vault)), key=rv.vault_version_number)

	def look(self) -> None:
		'''Every version reads the same both ways, and as it was committed, and none is gone but the oldest past Keep N Versions or a size limit.'''
		names = self.versions()
		for name in names:
			held = self.read(name)
			assert self.listed(name) == held, name
			assert held == self.first.setdefault(name, held), f'{name} is not what it was'
		known = sorted(self.first, key=rv.vault_version_number)
		# the newest one stays until the next is made, so Keep N Versions 1 keeps two
		keep = self.options['keep_n_versions'] and max(self.options['keep_n_versions'], 2)
		assert names == known[-(len(names) if 'backup_size_limit' in self.options else keep or len(known)):], 'a version is gone'
		# two names over one file are two rows, so a change list can be named for more than its version holds, which tests/version_view_ground_truth.py tells
		view_truth.WRONG[:] = [line for line in view_truth.WRONG if ': its list should be ' not in line or not (self.two or line.partition(':')[0] in self.older)]

	def entry(self, path: str) -> tuple:
		'''What stands at path: its kind, contents, mode and mtime; under Only Sync Attributes a file's mode, which every version sharing it takes, is left out, but not its mtime: a file whose mtime moved is copied.'''
		st = os.lstat(path)
		if stat.S_ISDIR(st.st_mode):
			return 'folder', None, st.st_mode, st.st_mtime_ns if self.folder_times else None
		if stat.S_ISLNK(st.st_mode):
			return 'link', os.readlink(path)
		file = os.open(path, os.O_RDONLY)
		text = os.read(file, 1 << 16).decode()
		os.close(file)
		return ('file', text, st.st_mtime_ns) if self.options['only_sync_attributes'] else ('file', text, st.st_mode, st.st_mtime_ns)

	def place(self, name: str, rel: str) -> 'str | None':
		'''Where the version in the folder name holds rel: each link of the vault's own on the way followed, and one of the monitored folder's at its end not.'''
		path = os.path.join(self.job.job_vault, name, rel)
		# a version more at each hop, and no test makes so many
		for _ in range(40):
			folder = self.folding.followed(os.path.dirname(path))
			path = folder and os.path.join(folder, os.path.basename(path))
			if not path or not os.path.lexists(path):
				return None
			if not os.path.islink(path) or not rv.is_version_folder_name(re.sub('^([.][.]/)*', '', os.readlink(path)).partition('/')[0]):
				return path
			path = os.path.join(folder, os.readlink(path))
		raise AssertionError(f'{rel} of {name} leads on without end')

	def read(self, name: str) -> dict:
		'''{rel: entry()} of the version in the folder name, as a person finds it who goes on by what each folder lists.'''
		found, pending = {}, ['']
		with self.folding.afterwards():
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
		'''The same as the commands read it, which follow a link of the vault by its text and by the name its folder lists.'''
		with self.folding.afterwards():
			return {rel: ('nothing',) if walked.kind == 'missing' else self.entry(walked.path)
				for rel, walked in rv.iter_version_entries(self.job.job_vault, rv.vault_version_number(name), '', listed={}) if rel}

	def monitored(self) -> dict:
		'''{rel: entry()} of the monitored folder.'''
		return {os.path.relpath(path, self.job.monitor): self.entry(path)
			for top, folders, files in os.walk(self.job.monitor) for path in (os.path.join(top, name) for name in folders + files)}

	def right(self) -> None:
		'''
		The newest version holds what the monitored folder holds, but for what is left out or skipped. A folder with a name left out can have the time it had before that name came, as no version
		is made for it alone. Not so where the version made since the last backup() added, removed or rewrote an entry of the folder: that backup had the folder's time to give.
		'''
		newest = self.read(self.versions()[-1])
		late = {os.path.dirname(name) for name in self.out}
		if self.seen != self.versions()[-1] and self.seen in self.first:
			before = self.first[self.seen]
			late -= {os.path.dirname(rel) for rel in {*before, *newest} if (before.get(rel) or ())[:2] != (newest.get(rel) or ())[:2]}
		def held(entries):
			return {rel: entry[:3] if rel in late else entry for rel, entry in entries.items() if not any((rel + '/').startswith(name + '/') for name in (*self.out, *self.skipped))}
		assert held(newest) == held(self.monitored())
		assert not set(newest) & {*self.out, *self.skipped}

	def list_names_as_the_version_does(self) -> None:
		'''
		What the newest version's change list leaves standing, row by row, is listed by the version under that very name, or not there: the commands read a list by the names that its version
		lists. And a row tells the delete of no name that was never there. Each name that the version made since the last backup() lists and the one before it did not has a row of its own, or is
		below a folder that a row made or moved there, or in a folder that the log says was copied whole as no row tracked it: the program writes no row for what comes that way, a freed name
		among it, so this check lets it pass. Not after a cut, whose start lists what it did itself.
		'''
		newest, told = self.versions()[-1], set()
		one_name = self.folding.one_name
		held = {one_name(rel): rel for rel in self.read(newest)}
		ever = {rel for name in self.versions()[-2:-1] for rel in self.read(name)}
		rows = self.rows()
		if len(self.versions()) > 1 and self.seen != newest and not self.cut:
			said = {rel.rstrip('/') for event, rel, _ in rows if event != 'delete'}
			below = tuple(rel for event, rel, _ in rows if event in ('create', 'move') and rel.endswith('/'))
			start, end = 'Copying ', ' whole: no row tracks it in the version'
			whole = tuple(os.path.relpath(line[len(start):-len(end)], self.job.monitor) + '/' for line in self.lines[self.lines_seen:] if line.endswith(end))
			assert not [rel for rel in set(self.read(newest)) - ever if rel not in said and not rel.startswith(below) and not (rel + '/').startswith(whole)]
		for event, rel, source in rows:
			rel, gone = rel.rstrip('/'), rel.rstrip('/') if event == 'delete' else source and source.rstrip('/')
			# (the tree of a cut batch can list what one name's folder held under the other name, which is how the start then tells it, and a copy left half written
			# by a command that outlived the cut, which the start removes and tells)
			assert event != 'delete' or rel in ever or self.cut and (one_name(rel) in map(one_name, ever) or rv.PARTIAL_COPY_NAME.fullmatch(os.path.basename(rel))), (event, rel)
			ever.update(rel + name[len(gone):] for name in list(ever) if event == 'move' and (name + '/').startswith(gone + '/'))
			ever.add(rel)
			left = {name for name in told if gone is not None and (name + '/').startswith(gone + '/')}
			told = told - left | ({rel + name[len(gone):] for name in left} if event == 'move' else set()) | ({rel} if event != 'delete' else set())
		assert {name: held[one_name(name)] for name in told if held.get(one_name(name), name) != name} == {}

	def rows(self) -> list:
		'''The newest version's change list: (event, rel, the rel it moved from) of each row, a folder's rels ending with /.'''
		list_, = (name for name in os.listdir(self.job.job_vault) if name.startswith(self.versions()[-1] + '--') and name.endswith('.nsv'))
		rel = lambda path: path and os.path.relpath(path, self.job.monitor) + '/' * path.endswith('/')
		return [(row.event, rel(row.path), rel(row.source_path)) for row in rv.iter_change_list(os.path.join(self.job.job_vault, list_)) if row.path != self.job.monitor]

	def texts(self) -> dict:
		'''{rel: text, None for a folder} of the newest version.'''
		return {rel: held[1] for rel, held in self.read(self.versions()[-1]).items()}

	def newest(self) -> dict:
		'''{rel: text} of the files of the newest version.'''
		return {rel: held[1] for rel, held in self.read(self.versions()[-1]).items() if held[0] == 'file'}

	def inodes(self) -> dict:
		'''{the inode number: the rel} of the files that the newest version holds, by which a copy shows that is made anew.'''
		top = os.path.join(self.job.job_vault, self.versions()[-1])
		return {os.lstat(path).st_ino: os.path.relpath(path, top) for here, _, names in os.walk(top) for path in (os.path.join(here, name) for name in names)}


def check_the_versions_made_since(monkeypatch, vault: Vault) -> None:
	'''
	tests/version_view_ground_truth.py opens files past the stand-in, so it cannot follow a link written in other letters, which a version that an older release made or wrote into can hold: from here on
	it reads the versions made since vault.older_release() ran, and Vault.look() the others.
	'''
	listed = view_truth.committed_folders
	monkeypatch.setattr(view_truth, 'committed_folders', lambda job_vault: [name for name in listed(job_vault) if name not in vault.older])


def one_of(*groups):
	'''
	The out of a backup that meets names one to the vault, all of them new: {a name: the one held in its place}, of each group, whichever the newest version holds. The first put there is
	held, and a new folder's are put there in the order that the folder lists them.
	'''
	def found(vault) -> dict:
		newest = vault.read(vault.versions()[-1])
		held = [next(name for name in group if name in newest) for group in groups]
		return {name: one for group, one in zip(groups, held) for name in group if name != one}
	return found


def by_number_alone(mode: str) -> None:
	'''For names that differ in a character that shows nothing: ext4 and f2fs take them for one, and the number that a listing gives tells it. No share is known to, and its client gives each name a number, or takes the server's.'''
	if mode in ('share', 'serverino'):
		pytest.skip('no share takes such names for one')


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


@state(tree={'caf\u00e9/f': 'f', '\u2764\ufe0f': 'g', '\u00c5': 'a'}, one_name=by_case_and_accents, by_number=True)
def renamed_in_how_it_is_written(vault):
	# an accent as one character and as two, and with the case changed too; a heart that asks for its picture, and one that does not
	vault.move('caf\u00e9', 'cafe\u0301')
	vault.backup(('move', 'cafe\u0301/', 'caf\u00e9/'))
	vault.move('\u2764\ufe0f', '\u2764')
	vault.backup(('move', '\u2764', '\u2764\ufe0f'))
	vault.move('\u00c5', 'a\u030a')
	vault.backup(('move', 'a\u030a', '\u00c5'))


@state(tree={'caf\u00e9': 'composed', 'd/caf\u00e9/k': 'k', 'k': 'k'}, one_name=by_case_and_accents)
def two_names_that_differ_in_an_accent(vault):
	# casefold() tells them apart and the vault does not
	vault.write({'cafe\u0301': 'decomposed', 'd/cafe\u0301/k': 'other'})
	out = {'cafe\u0301': 'caf\u00e9', 'd/cafe\u0301': 'd/caf\u00e9'}
	vault.backup(('create', 'cafe\u0301'), ('create', 'd/cafe\u0301/'), out=out, told=out)
	vault.write({'cafe\u0301': 'later'})
	vault.backup(('modify', 'cafe\u0301'), told=['cafe\u0301'])
	assert len(vault.versions()) == 1
	vault.backup()
	# freed in the batch in which the other goes
	vault.remove('caf\u00e9')
	vault.remove('d/caf\u00e9/')
	vault.backup(('delete', 'caf\u00e9'), ('delete', 'd/caf\u00e9/k'), ('delete', 'd/caf\u00e9/'), out={})
	vault.write({'CAF\u00c9': 'in capitals'})
	vault.backup(('create', 'CAF\u00c9'), out={'CAF\u00c9': 'cafe\u0301'}, told=['CAF\u00c9'])


@state(tree={'\u2764\ufe0f': 'g', '\u2600\ufe0f': 's', 'k': 'k'}, one_name=by_case_and_accents, by_number=True)
def two_names_that_differ_in_what_shows_nothing(vault):
	out = {'\u2764': '\u2764\ufe0f', '\u2600': '\u2600\ufe0f'}
	vault.write({'\u2764': 'other', '\u2600': 'more'})
	vault.backup(('create', '\u2764'), ('create', '\u2600'), out=out, told=out)
	vault.backup()
	# pins what stays (docs/limitations.md): once the one held goes, the other is found at its next change, or at the next start
	vault.remove('\u2764\ufe0f')
	vault.remove('\u2600\ufe0f')
	vault.backup(('delete', '\u2764\ufe0f'), ('delete', '\u2600\ufe0f'))
	assert vault.newest() == {'k': 'k'}
	vault.write({'\u2764': 'changed'})
	vault.backup(('modify', '\u2764'), out={'\u2600': '\u2600\ufe0f'})
	vault.backup(out={})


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


@state(tree={'makefile': 'mm', 'Makefile': 'M', 'k': 'k', 'd/sub/k': 'k', 'd/SUB/l': 'l'}, out=one_of(('makefile', 'Makefile'), ('d/sub', 'd/SUB')))
def both_there_from_the_first_version_on(vault):
	vault.backup()
	assert len(vault.versions()) == 1
	folder, file = sorted(vault.out.values(), key=len)
	inside = f'{folder}/{"k" if folder == "d/sub" else "l"}'
	vault.remove(file)
	vault.remove(folder + '/')
	vault.backup(('delete', file), ('delete', inside), ('delete', folder + '/'), out={})


@state(tree={'k': 'k'})
def two_new_names_in_one_batch(vault):
	# neither stands in the version as the replay asks whether it can be written
	# a pair in each folder, as a third name between the two is a state of its own on a share, and which name a folder lists between two others is its filesystem's to say
	# (test_two_new_names_with_a_third_between_them_fail_each_attempt_where_a_client_says_that_nothing_is_there)
	vault.write({'New': 'N', 'new': 'n', 'x/New': 'N', 'x/new': 'n', 'y/Sub/k': 'k', 'y/sub/l': 'l', 'z/doc': 'd', 'z/Doc/k': 'k'})
	pairs = one_of(('New', 'new'), ('x/New', 'x/new'), ('y/Sub', 'y/sub'), ('z/doc', 'z/Doc'))
	vault.backup(('create', 'new'), ('create', 'New'), ('create', 'x/'), ('create', 'y/'), ('create', 'z/'), out=pairs)
	held = dict(vault.out)
	made = vault.versions()
	vault.backup()
	assert vault.versions() == made and vault.out == held
	# once held, a name stays, whatever is written first
	left, one = next((name, one) for name, one in held.items() if name in ('New', 'new'))
	vault.write({left: 'other', one: 'its own'})
	vault.backup(('modify', left), ('modify', one), told=[left])


@state(tree={'k': 'k'})
def two_new_names_and_one_goes_on(vault):
	# the monitored folder is ahead of the batch that made them: the first of each pair is gone as the batch runs, so the other one has its place, and its move is the next batch's
	vault.write({'Makefile': 'M', 'makefile': 'mm', 'Sub/k': 'k', 'sub/l': 'l'})
	vault.move('Makefile', 'z')
	vault.move('Sub', 'zz')
	vault.two = True
	vault.backup(('create', 'Makefile'), ('create', 'makefile'), ('create', 'Sub/'), ('create', 'sub/'))
	assert vault.newest() == {'k': 'k', 'makefile': 'mm', 'sub/l': 'l'} and vault.told() == {}
	vault.two = False
	vault.backup(('move', 'z', 'Makefile'), ('move', 'zz/', 'Sub/'))


@state(tree={'d/new': 'n', 'e/k': 'k', 'k': 'k'})
def a_second_new_name_comes_as_a_moves_old_copy(vault):
	# the batch tells a move by a delete and a create, as to another watch, so the second of two new names is a hard link of the old copy: it comes after the first one's copy and takes no place from it
	vault.move('d/new', 'e/new')
	vault.write({'e/New': 'N'})
	linked, real = [], rv.TreeWriter.link_kept
	with vault.monkeypatch.context() as patched:
		patched.setattr(rv.TreeWriter, 'link_kept', lambda writer, old, source, rel, *args: linked.append(rel) or real(writer, old, source, rel, *args))
		vault.backup(('create', 'e/New'), ('delete', 'd/new'), ('create', 'e/new'), out={'e/new': 'e/New'}, told=['e/new'])
	assert linked == ['e/new']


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
	# the one held to another name, and one of its name made again, as an editor saves: it keeps its place, in one batch and in two
	vault.move('makefile', 'makefile~')
	vault.write({'makefile': 'again'})
	vault.backup(('move', 'makefile~', 'makefile'), ('create', 'makefile'))
	vault.remove('makefile~')
	vault.backup(('delete', 'makefile~'))
	vault.move('makefile', 'makefile~')
	vault.write({'makefile': 'and again'})
	vault.backup(('move', 'makefile~', 'makefile'))
	vault.backup(('create', 'makefile'))
	vault.move('Makefile', 'away')
	vault.backup(('move', 'away', 'Makefile'), out={})
	vault.backup()


@state(tree={'Makefile': 'M', 'k': 'k'})
def renamed_in_case_beside_a_third(vault):
	vault.write({'MAKEFILE': 'mm'})
	vault.backup(('create', 'MAKEFILE'), out={'MAKEFILE': 'Makefile'}, told=['MAKEFILE'])
	vault.move('Makefile', 'makefile')
	vault.backup(('move', 'makefile', 'Makefile'), out={'MAKEFILE': 'makefile'})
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
	vault.chmod('makefile', 0o600)
	vault.chmod('sub', 0o700)
	sub_at(1000)
	vault.backup(('create', 'makefile'), ('attrib', 'makefile'), ('create', 'sub/'), ('modify', 'k'), out={'makefile': 'Makefile', 'sub': 'Sub'}, told=['makefile', 'sub'])
	vault.chmod('makefile', 0o640)
	sub_at(2000)
	vault.write({'k': '3'})
	vault.backup(('attrib', 'makefile'), ('attrib', 'sub/'), ('modify', 'k'), told=['makefile', 'sub'])
	vault.write({'sub/z2': 'z', 'k': '4'})
	sub_at(3000)
	vault.backup(('create', 'sub/z2'), ('modify', 'k'), told=['sub'])
	vault.chmod('Makefile', 0o604)
	vault.chmod('Sub', 0o750)
	vault.backup(('attrib', 'Makefile'), ('attrib', 'Sub/'))
	vault.backup()


@state(tree={'Makefile': 'M', 'Sub/k': 'k', 'k': 'k'})
def attributes_of_the_second_as_the_first_goes(vault):
	# made anew whole, not as a folder with nothing in it
	vault.write({'makefile': 'mm', 'sub/y': 'y', 'sub/z/w': 'w'})
	vault.backup(('create', 'makefile'), ('create', 'sub/'), out={'makefile': 'Makefile', 'sub': 'Sub'}, told=['makefile', 'sub'])
	vault.remove('Makefile')
	vault.remove('Sub/')
	vault.chmod('makefile', 0o600)
	vault.chmod('sub', 0o700)
	vault.backup(('delete', 'Makefile'), ('delete', 'Sub/'), ('attrib', 'makefile'), ('attrib', 'sub/'), out={})


@state(tree={'ABC': '1', 'k': 'k'})
def three_names(vault):
	vault.write({'abc': '2', 'Abc': '3'})
	vault.backup(('create', 'abc'), ('create', 'Abc'), out={'Abc': 'ABC', 'abc': 'ABC'}, told=['Abc', 'abc'])
	vault.write({'aBC': '4', 'Abc': '33'})
	vault.backup(('create', 'aBC'), ('modify', 'Abc'), out={'Abc': 'ABC', 'abc': 'ABC', 'aBC': 'ABC'}, told=['aBC', 'Abc'])
	# the one that the batch writes takes the place, so the others are not looked at: no line of them, nor of abc, which was refused beside ABC before the batch began
	vault.remove('ABC')
	vault.write({'abc': '11'})
	vault.backup(('delete', 'ABC'), ('modify', 'abc'), out={'aBC': 'abc', 'Abc': 'abc'})
	vault.backup()
	vault.remove('abc')
	vault.backup(('delete', 'abc'), out={'aBC': 'Abc'}, told=['aBC'])
	vault.backup()


@state(tree={'cc/k': 'k', 'k': 'k'})
def the_holder_changes_in_the_batch(vault):
	# one line, which names the one held in the end
	vault.write({'CC/l': 'l'})
	vault.backup(('create', 'CC/'), out={'CC': 'cc'}, told=['CC'])
	vault.move('cc', 't')
	vault.write({'Cc': 'a file', 'CC/l': 'l2', 'k': '2'})
	vault.backup(('move', 't/', 'cc/'), ('create', 'Cc'), ('modify', 'CC/l'), ('modify', 'k'), out=one_of(('Cc', 'CC')))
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
	vault.chmod('sub/D', 0o700)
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
	vault.backup(('move', 'sub/x/', 'Sub/'), out=one_of(('sub/k', 'sub/K')))
	vault.backup()
	vault.remove('sub/')
	vault.backup(('delete', 'sub/'), out={})


@state(tree={'Sub/a': 'a', 'Sub/k': 'k', 'Sub/l': 'l', 'k': 'k'})
def the_first_of_two_folders_goes_while_the_second_changes(vault):
	# what changes in the second one is no change of the first one's files, which move away in the same batch
	vault.write({'sub/k': 'kk', 'sub/m': 'm'})
	vault.backup(('create', 'sub/'), out={'sub': 'Sub'}, told=['sub'])
	held = set(vault.inodes())
	vault.move('Sub', 'other')
	vault.write({'sub/k': 'k3'})
	vault.backup(('move', 'other/', 'Sub/'), ('modify', 'sub/k'), out={})
	assert held <= set(vault.inodes())
	# one folder merged into the other by hand
	vault.write({'Sub/a': 'a2', 'Sub/k': 'k4', 'Sub/m': 'm2'})
	vault.backup(('create', 'Sub/'), out={'Sub': 'sub'}, told=['Sub'])
	vault.move('sub/k', 'Sub/k')
	vault.move('sub/m', 'Sub/n')
	vault.remove('sub/')
	vault.backup(('move', 'Sub/k', 'sub/k'), ('move', 'Sub/n', 'sub/m'), ('delete', 'sub/'), out={})


@state(tree={'Sub/d/k': 'k', 'Sub/d/l': 'l'})
def alike_two_folders_up(vault):
	vault.write({'sub/d/k': 'other'})
	vault.backup(('create', 'sub/'), out={'sub': 'Sub'}, told=['sub'])
	vault.move('Sub', 'other')
	vault.write({'sub/d/k': 'k2'})
	vault.backup(('move', 'other/', 'Sub/'), ('modify', 'sub/d/k'), out={})


@state(tree={'P/q/R/x': 'x', 'P/q/k': 'k', 'k': 'k'})
def three_alike_two_folders_up_in_one_chain(vault):
	vault.write({'p/q/r/x': 'px', 'p/Q/R/x': 'pQ', 'P/Q/r/y': 'PQ'})
	vault.backup(('create', 'p/'), ('create', 'P/Q/'), out={'p': 'P', 'P/Q': 'P/q'}, told=['p', 'P/Q'])
	vault.move('P/q', 'away')
	vault.move('P', 'gone')
	vault.write({'p/q/r/x': 'px2'})
	vault.backup(('move', 'away/', 'P/q/'), ('move', 'gone/', 'P/'), ('modify', 'p/q/r/x'), out=one_of(('p/q', 'p/Q')))
	vault.backup()
	vault.move('p/Q', 'gone/q')
	vault.move('gone', 'p/Q')
	vault.move('p', 'P')
	both = one_of(('P/q', 'P/Q'))
	vault.backup(('move', 'gone/q/', 'p/Q/'), ('move', 'p/Q/', 'gone/'), ('move', 'P/', 'p/'), out=lambda vault: {**both(vault), **({} if 'P/Q' in both(vault) else one_of(('P/Q/q', 'P/Q/Q'))(vault))})
	vault.backup()


@state(tree={'top/Sub/k': 'k', 'top/x': 'x'})
def a_folder_above_two_moved(vault):
	vault.write({'top/sub/l': 'l'})
	vault.backup(('create', 'top/sub/'), out={'top/sub': 'top/Sub'}, told=['top/sub'])
	vault.move('top', 'new')
	vault.backup(('move', 'new/', 'top/'), out={'new/sub': 'new/Sub'}, told=['new/sub'])
	vault.chmod('new/sub', 0o700)
	vault.move('new', 'top')
	vault.backup(('attrib', 'new/sub/'), ('move', 'top/', 'new/'), out={'top/sub': 'top/Sub'}, told=['top/sub'])
	vault.remove('top/Sub/')
	vault.backup(('delete', 'top/Sub/'), out={})


@state(tree={'d/a': 'a', 'd/s/a': 'b', 'k': 'k'})
def a_second_name_in_a_folder_that_moves(vault):
	# which of the two the vault holds is told by what the move brought there, not by what stood there when the batch began
	vault.move('d', 'e')
	vault.write({'e/A/x': 'x', 'e/s/A': 'B'})
	vault.backup(('move', 'e/', 'd/'), ('create', 'e/A/'), ('create', 'e/s/A'), out={'e/A': 'e/a', 'e/s/A': 'e/s/a'}, told=['e/A', 'e/s/A'])
	vault.backup()


@state(tree={'d/a': 'a', 'd/s/x': 'x', 'k': 'K', 'l/x': 'L', 'f/A': 'fA', 'f/S/x': 'fS'})
def a_place_left_again_whose_name_is_taken_anew(vault):
	# nothing in the monitored folder tells any more that a second name stood in d
	vault.move('k', 'd/A')
	vault.move('l', 'd/S')
	vault.move('d', 'e')
	vault.move('f', 'd')
	vault.backup(('move', 'd/A', 'k'), ('move', 'd/S/', 'l/'), ('move', 'e/', 'd/'), ('move', 'd/', 'f/'), out={'e/A': 'e/a', 'e/S': 'e/s'}, told=['e/A', 'e/S'])
	vault.backup()


@state(tree={**{f'big/{n}': str(n) for n in range(5)}, 'd/x': 'x', 'k': 'k'}, alike=False)
def moves_with_no_two_names_alike(vault):
	# each stays one: nothing is copied anew
	held = set(vault.inodes())
	vault.move('big', 'd/in')
	vault.move('d', 'e')
	vault.backup(('move', 'd/in/', 'big/'), ('move', 'e/', 'd/'))
	assert vault.rows() == [('move', 'd/in/', 'big/'), ('move', 'e/', 'd/')]
	vault.move('k', 'e/n')
	vault.move('e/in', 'e/bigger')
	vault.move('e', 'f')
	vault.backup(('move', 'e/n', 'k'), ('move', 'e/bigger/', 'e/in/'), ('move', 'f/', 'e/'))
	assert set(vault.inodes()) == held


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


@state(tree={'Sub/a': 'a', 'Sub/b': 'b', 'k': 'k'}, keep_n_versions=2)
def two_folders_change_places(vault):
	vault.write({'sub/a': 'aa', 'sub/c': 'cc'})
	vault.backup(('create', 'sub/'), out={'sub': 'Sub'}, told=['sub'])
	vault.move('Sub', 'x')
	vault.move('sub', 'Sub')
	vault.move('x', 'sub')
	vault.backup(('move', 'x/', 'Sub/'), ('move', 'Sub/', 'sub/'), ('move', 'sub/', 'x/'), out=one_of(('Sub', 'sub')))
	vault.backup()
	one, other = vault.out['sub' if 'sub' in vault.out else 'Sub'], *vault.out
	vault.move(one, f'{other}/{one}')
	vault.backup(('move', f'{other}/{one}/', one + '/'), out={})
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


@state(tree={'Photos/a': 'a', 'd/Makefile': 'M', 'k': 'k'}, skip=['/Photos/', '/d/Makefile', '/f/makefile'], skipped=['Photos', 'd/Makefile'])
def one_skipped_as_a_folder_or_by_its_place(vault):
	vault.write({'photos/a': 'pa', 'd/makefile': 'mm'})
	vault.backup(('create', 'photos/'), ('create', 'd/makefile'))
	vault.write({'photos/a': 'pa2', 'photos/b': 'b'})
	vault.backup(('modify', 'photos/a'), ('create', 'photos/b'))
	vault.backup()
	# at its next place the pattern hides neither, and at the one after it the one held
	vault.move('d', 'e')
	vault.skipped = ['Photos']
	vault.backup(('move', 'e/', 'd/'), out={'e/Makefile': 'e/makefile'}, told=['e/Makefile'])
	vault.move('e', 'f')
	vault.skipped = ['Photos', 'f/makefile']
	vault.backup(('move', 'f/', 'e/'), out={})
	vault.backup()


@state(tree={'k': 'k'})
def the_first_by_name_gone_before_its_copy(vault):
	# nothing of it is in the version, so the other one has its place
	vault.write({'makefile': 'mm', 'Makefile': 'M', 'k': '2'})
	copied = rv.TreeWriter.copy
	def copy(writer, source, rel, *args):
		if rel == 'Makefile' and os.path.lexists(source):
			os.remove(source)
		return copied(writer, source, rel, *args)
	with vault.monkeypatch.context() as patched:
		patched.setattr(rv.TreeWriter, 'copy', copy)
		vault.backup(('create', 'makefile'), ('create', 'Makefile'), ('modify', 'k'))
	vault.backup(('delete', 'Makefile'))


@state(tree={'Makefile': 'M0', 'k': 'k'}, keep_n_versions=2)
def two_versions_kept(vault):
	vault.write({'makefile': 'mm'})
	vault.backup(('create', 'makefile'), out={'makefile': 'Makefile'}, told=['makefile'])
	for number in range(1, 4):
		vault.write({'Makefile': f'M{number}', 'makefile': f'm{number}'})
		vault.backup(('modify', 'Makefile'), ('modify', 'makefile'), told=['makefile'])
	vault.move('Makefile', 'MAKEFILE')
	vault.backup(('move', 'MAKEFILE', 'Makefile'), out={'makefile': 'MAKEFILE'})
	vault.backup()


@state(tree={'readme': 'r', 'Dir/f': 'f', 'Dir/s/g': 'g', 'notes': 'n', 'k': 'k'}, whole=True)
def the_monitored_folder_folds_too(vault):
	# a program names an entry in other letters than its folder lists it, and the watcher too: it is that entry, with no line and no row of its own
	def tracked(*names):
		manifest = rv.VaultManifest(vault.job.job_vault)
		found = [name for name in names if manifest.tracks(name)]
		manifest.close()
		return found
	vault.write({'README': 'later'})
	vault.backup(('modify', 'README'))
	vault.write({'dir/F': 'ff', 'dir/new': 'n'})
	vault.chmod('DIR/s', 0o700)
	vault.backup(('modify', 'dir/F'), ('create', 'dir/new'), ('attrib', 'DIR/s/'))
	assert tracked('README', 'dir', 'DIR', 'dir/F', 'readme', 'Dir/new') == ['readme', 'Dir/new']
	vault.move('README', 'moved')
	vault.move('DIR/S', 'taken')
	vault.backup(('move', 'moved', 'README'), ('move', 'taken/', 'DIR/S/'))
	vault.remove('NOTES')
	vault.remove('dir/')
	vault.backup(('delete', 'NOTES'), ('delete', 'dir/'))
	vault.backup()


@state(tree={'Photos/a': 'a', 'readme': 'r', 'stra\u00dfe/k': 'k', 'strasse/k': 'other', 'k': 'k'}, one_name=by_lower_case)
def a_vault_with_a_narrower_rule(vault):
	# a server's table is narrower than casefold(): straße and strasse are two names there, and both are held
	vault.move('Photos', 'photos')
	vault.backup(('move', 'photos/', 'Photos/'))
	vault.move('readme', 'README')
	vault.backup(('move', 'README', 'readme'))
	vault.move('stra\u00dfe', 'STRA\u00dfE')
	vault.backup(('move', 'STRA\u00dfE/', 'stra\u00dfe/'))
	vault.move('strasse', 'STRASSE')
	vault.backup(('move', 'STRASSE/', 'strasse/'))
	vault.backup()
	# each line names the one that stands in the way, not the other, which is the same to casefold()
	vault.write({'Strasse/k': '3', 'Stra\u00dfe/k': '4'})
	out = {'Strasse': 'STRASSE', 'Stra\u00dfe': 'STRA\u00dfE'}
	vault.backup(('create', 'Strasse/'), ('create', 'Stra\u00dfe/'), out=out, told=out)


@state(tree={'Makefile': 'M', 'Sub/k': 'k', 'k': 'k'})
def the_held_one_leaves_before_its_batch(vault):
	# the monitored folder is ahead: the held one has another name by the time the batch that made the second is taken, and its rename is a later batch's. The first batch holds that new name alone, the next a change beside it
	vault.write({'makefile': 'mm', 'sub/k': 'other', 'k': '2'})
	vault.move('Makefile', 'old')
	vault.move('Sub', 'olds')
	held = set(vault.inodes())
	vault.two = True
	vault.backup(('create', 'makefile'))
	assert vault.newest() == {'Makefile': 'M', 'Sub/k': 'k', 'k': 'k'} and vault.told() == {'makefile': 'Makefile'}
	vault.backup(('create', 'sub/'), ('modify', 'k'))
	assert vault.newest() == {'Makefile': 'M', 'Sub/k': 'k', 'k': '2'} and vault.told() == {'sub': 'Sub'}
	vault.two = False
	vault.backup(('move', 'old', 'Makefile'), ('move', 'olds/', 'Sub/'))
	assert len(held & set(vault.inodes())) == 2


@state(tree={'cc/b': 'b', 'cc/d': 'd', 'k': 'k'})
def the_held_one_renamed_in_case_before_its_batch(vault):
	# and one of its old name made after it
	vault.move('cc/b', 'Cc')
	vault.remove('Cc')
	vault.move('cc', 'Cc')
	vault.write({'cc/': None})
	vault.two = True
	vault.backup(('move', 'Cc', 'cc/b'))
	vault.two = False
	vault.backup(('delete', 'Cc'), ('move', 'Cc/', 'cc/'), ('create', 'cc/'), out=one_of(('cc', 'Cc')) if 'cc' in vault.read(vault.versions()[-1]) else None)
	vault.backup()


@state(tree={'a/Makefile': 'M', 'a/makefile2': 'x', 'k': 'k'})
def three_batches_ahead(vault):
	# a second name comes and the held one goes on before the second's batch runs: the held one keeps its place. Then the second goes on and the held one's name is taken anew, both ahead of their batches
	vault.write({'a/makefile': 'mm'})
	vault.move('a/Makefile', 'b')
	vault.two = True
	vault.backup(('create', 'a/makefile'))
	assert vault.newest() == {'a/Makefile': 'M', 'a/makefile2': 'x', 'k': 'k'} and vault.told() == {'a/makefile': 'a/Makefile'}
	vault.move('a/makefile', 'c')
	vault.write({'a/Makefile': 'M3'})
	vault.backup(('move', 'b', 'a/Makefile'))
	assert vault.newest() == {'a/Makefile': 'M3', 'a/makefile2': 'x', 'b': 'M', 'k': 'k'}
	vault.two = False
	vault.backup(('move', 'c', 'a/makefile'), ('create', 'a/Makefile'))


@state(tree={'a/file': 'F', 'b/file': 'g', 'k': 'k'}, alike=False)
def one_moved_over_another_while_the_daemon_is_down(vault):
	# its old copy is linked in, with no look whether its place was free: what stands there has its own name
	held = {number for number, rel in vault.inodes().items() if rel == 'a/file'}
	vault.move('a/file', 'b/file')
	vault.backup()
	assert {number for number, rel in vault.inodes().items() if rel == 'b/file'} == held


@state(tree={'B/cc': 'x' * 5000, 'Cc/x': 'x', 'k': 'k'}, alike=False)
def a_file_renamed_in_case_whose_folder_moves_while_the_daemon_is_down(vault):
	# one comparison finds both the file's new letters and its folder's move: the newest version holds it under them, and each list is named for what its version holds (tests/version_view_ground_truth.py).
	# No look here is under other letters than its entry's (alike=False): old_copy() reads the deleted folder's listing before it looks below it
	vault.move('B/cc', 'B/Cc')
	vault.move('B', 'Cc/B')
	vault.backup()


@state(tree={'Photos/x': 'x', 'Photos/y': 'y', 'k': 'k'})
def one_left_out_goes_from_a_folder_renamed_in_case(vault):
	vault.write({'Photos/X': 'other'})
	vault.backup(('create', 'Photos/X'), out={'Photos/X': 'Photos/x'}, told=['Photos/X'])
	vault.move('Photos', 'photos')
	vault.remove('photos/X')
	vault.remove('photos/y')
	vault.backup(('move', 'photos/', 'Photos/'), ('delete', 'photos/X'), ('delete', 'photos/y'), out={})


@state(tree={'Sub/a': 'a file', 'Sub/Makefile': 'M', 'k': 'k'})
def two_names_in_a_folder_renamed_in_case(vault):
	# FAILS where such a folder is put there anew: of two names in it the one put there first was held then, a folder before a file, whichever was held until then
	vault.write({'Sub/A/k': 'in a folder', 'Sub/makefile': 'mm'})
	out = {'Sub/A': 'Sub/a', 'Sub/makefile': 'Sub/Makefile'}
	vault.backup(('create', 'Sub/A/'), ('create', 'Sub/makefile'), out=out, told=out)
	vault.move('Sub', 'SUB')
	out = {'SUB/A': 'SUB/a', 'SUB/makefile': 'SUB/Makefile'}
	vault.backup(('move', 'SUB/', 'Sub/'), out=out, told=out)
	vault.backup()


@state(tree={'Sub/a': 'a', 'Sub/d/b': 'b', 'k': 'k'})
def a_rename_in_case_in_a_folder_left_out(vault):
	# no row tells of it, though a look by its name finds an entry of that very name in the folder that is held
	vault.write({'sub/A': 'other', 'sub/D/c': 'c'})
	vault.backup(('create', 'sub/'), out={'sub': 'Sub'}, told=['sub'])
	vault.move('sub/A', 'sub/a')
	vault.move('sub/D', 'sub/d')
	vault.write({'k': '2'})
	vault.backup(('move', 'sub/a', 'sub/A'), ('move', 'sub/d/', 'sub/D/'), ('modify', 'k'), told=['sub'])
	assert vault.rows() == [('modify', 'k', None)]


@state(tree={'Sub/k': 'k', 'k': 'k', 'd/In/l': 'l', 'd/x': 'x', 'd/Old/o': 'o', 'Makefile': 'M'})
def found_by_scans(vault):
	# a batch of scans tells of no place that it touched: what is compared tells which names went
	vault.write({'sub/l': 'l'})
	vault.backup(('create', 'sub/'), out={'sub': 'Sub'}, told=['sub'])
	vault.remove('Sub/')
	vault.scanned('Sub', out={})
	vault.move('d/In', 'd/in')
	vault.scanned('d')
	vault.write({'d/New': 'N', 'd/new': 'n', 'd/Sub/k': 'k', 'd/sub/l': 'l', 'd/old/p': 'p'})
	pairs = ('d/New', 'd/new'), ('d/Sub', 'd/sub'), ('d/Old', 'd/old')
	if vault.folding.answers is None:
		vault.scanned('d', out=one_of(*pairs))
	else:
		# pins what stays on a share whose client goes on saying that nothing is at a name (tests/folding.py): it saw that no d/sub is there, d is listed for d/old beside d/Old once d/Sub is made, and so
		# the second folder counts as free, and the server refuses to make it. The attempt fails, and the next one, a start's comparison, leaves one of the two out; no version lost anything
		with pytest.raises(rv.JobFailure, match='making the folder .*/d/[sS]ub in the version failed'):
			vault.scanned('d')
		assert {os.path.basename(path).lower() for path in vault.folding.denied} == {'sub'}
		vault.folding.later()
		vault.backup(out=one_of(*pairs))
	assert vault.out['d/old'] == 'd/Old'
	# the monitored folder ahead of the scan
	vault.write({'makefile': 'mm', 'e/x': 'x'})
	vault.move('Makefile', 'e/m')
	vault.two = True
	vault.scanned('e')
	vault.backup(('create', 'makefile'))
	assert vault.newest()['Makefile'] == 'M' and vault.told() == {'makefile': 'Makefile'}
	vault.two = False
	vault.backup(('move', 'e/m', 'Makefile'), ('create', 'e/'))


@pytest.mark.parametrize('only_sync_attributes', [False, True], ids=['attributes_copied', 'only_sync_attributes'])
@pytest.mark.parametrize('name', STATES)
def test_a_version_holds_what_it_held_whatever_becomes_of_names_that_differ_in_case_alone(job, monkeypatch, mode, name, only_sync_attributes):
	# FAILS: of two such names the newest version keeps one file, one of the two, with no line
	steps, options = STATES[name]
	options = {**options, 'only_sync_attributes': only_sync_attributes}
	if options.pop('by_number', False):
		by_number_alone(mode)
	if 'skip' in options:
		options['skip_list'] = rv.SkipList(job.monitor, options.pop('skip'))
	alike = options.pop('alike', True)
	vault = Vault(job, monkeypatch, mode, **options)
	steps(vault)
	# the state met two spellings of one name, or has none to meet: each open of the database looks for the one spelling that only a vault which takes two for one finds
	assert bool(vault.folding.reached - {rv.MANIFEST_FILE_NAME.upper()}) == alike
	# a rename in case alone is no failed one, nor one of an accent's writing
	assert not [line for line in vault.lines if re.match('Traceback|Not renaming|Failed to move', line)]


# {two kinds: (what the first name is, what the second is), as Vault.write() takes them}
PAIRS = {'two_files': ('M', 'mm'), 'two_folders': ({'k': 'K', 'own': 'o'}, {'k': 'kk', 'z': 'z'}), 'a_folder_and_a_file': ({'k': 'K'}, 'file'), 'a_file_and_a_folder': ('file', {'k': 'K'}),
	'a_folder_and_a_link_to_it': ({'k': 'K'}, ('Name',)), 'a_link_and_a_folder': (('name',), {'k': 'K'}), 'two_links': (('there',), ('elsewhere',)), 'a_file_and_a_link': ('M', ('elsewhere',)),
	'a_link_and_a_file': (('there',), 'mm')}


def planted(name: str, what) -> tuple:
	'''The files of what at name as Vault.write() takes them, and its rel, a folder's ending with /.'''
	return ({f'{name}/{rel}': text for rel, text in what.items()}, name + '/') if isinstance(what, dict) else ({name: what}, name)


def kinds_of(pair: str, names: tuple) -> list:
	'''PAIRS[pair] for a pair of names: a link there to Name or to name leads to the entry of that place among names, so it leads to the folder whatever the names are.'''
	return [(names[('Name', 'name').index(what[0])],) if isinstance(what, tuple) and what[0] in ('Name', 'name') else what for what in PAIRS[pair]]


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


@pytest.mark.parametrize('names, one_name', [(('Name', 'name'), by_case_and_accents), (('caf\u00e9', 'cafe\u0301'), by_case_and_accents), (('caf\u00e9', 'cafe\u0301'), by_accents)],
	ids=['case', 'an_accent', 'an_accent_where_the_cases_are_told_apart'])
@pytest.mark.parametrize('at', ['the_first_version', 'a_start', 'a_batch'])
@pytest.mark.parametrize('pair', PAIRS)
def test_of_two_new_names_one_is_held_and_the_other_told_until_it_goes(job, monkeypatch, mode, pair, at, names, one_name):
	# FAILS: a folder beside a file or a link of its name, or its own link in lower case (ln -s Photos photos), made a version at each start, and Keep N Versions dropped a real one for each
	kinds = kinds_of(pair, names)
	(first, one), (second, other) = planted(names[0], kinds[0]), planted(names[1], kinds[1])
	seed, both, out = {'k': '1', 'in/deep/x': 'x'}, {**first, **second}, one_of(names)
	vault = Vault(job, monkeypatch, mode, {**seed, **(both if at == 'the_first_version' else {})}, one_name=one_name, out=out if at == 'the_first_version' else {}, keep_n_versions=3)
	if at != 'the_first_version':
		vault.write(both)
		vault.backup(*((('create', one), ('create', other)) if at == 'a_batch' else ()), out=out)
	held = one if names[0] in vault.out.values() else other
	for text in ('2', '3', '4'):
		vault.write({'k': text})
		vault.backup(('modify', 'k'))
	made = vault.versions()
	for _ in range(3):
		vault.backup()
	assert vault.versions() == made and len(made) == 3
	vault.remove(held)
	vault.backup(('delete', held), out={})


@pytest.mark.parametrize('names', [('Name', 'name'), ('caf\u00e9', 'cafe\u0301'), ('photos', 'photos\ufe0f')], ids=['case', 'an_accent', 'what_shows_nothing'])
@pytest.mark.parametrize('text', ['itself', 'the_folder', 'through_itself', 'a_name_past_the_limit'])
@pytest.mark.parametrize('order', ['the_folder_first', 'the_link_first'])
@pytest.mark.parametrize('at', ['a_start', 'a_batch', 'two_batches'])
def test_a_folder_and_a_link_of_its_name_that_leads_nowhere_do_not_fail_the_attempt(job, monkeypatch, mode, at, order, text, names):
	# FAILS: OSError: [Errno 40] Too many levels of symbolic links, or [Errno 36] File name too long, at every attempt: the folder's rows were looked at through the link
	if names[0] == 'photos':
		by_number_alone(mode)
	folder, link = names if order == 'the_folder_first' else reversed(names)
	to = {'itself': link, 'the_folder': folder, 'through_itself': f'{link}/in', 'a_name_past_the_limit': 'n' * 300}[text]
	made = {folder + '/': {f'{folder}/in': 'i', f'{folder}/s/in': 'i'}, link: {link: (to,)}}
	vault, out = Vault(job, monkeypatch, mode, {'k': 'k'}, one_name=by_case_and_accents), one_of(names)
	order = [folder + '/', link] if order == 'the_folder_first' else [link, folder + '/']
	for name in order:
		vault.write(made[name])
		if at == 'two_batches':
			vault.backup(('create', name), out={} if name == order[0] else out)
	if at != 'two_batches':
		vault.backup(*(('create', name) for name in order if at == 'a_batch'), out=out)
	# a folder is made at once, a link once its copy is done: made in one batch, the folder is held
	assert at == 'two_batches' or vault.out == {link: folder}
	vault.backup()
	held = next(name for name in order if name.rstrip('/') in vault.out.values())
	vault.remove(held)
	vault.backup(('delete', held), *([('modify', 'k')] if names[0] == 'photos' else []), out={} if names[0] != 'photos' else {next(name for name in names if name != held.rstrip('/')): ''}, told=())
	vault.backup(out={})


@pytest.mark.parametrize('comes', ['before_the_replay', 'before_the_verification'])
def test_a_second_name_that_comes_while_the_batch_runs_is_left_out_of_it(job, monkeypatch, mode, comes):
	# FAILS: the walk that copies the new folder, or the comparison after it, meets a name that nothing told of before, and its copy went over the other's
	vault = Vault(job, monkeypatch, mode, {'k': 'k'})
	vault.write({'new/Makefile': 'M'})
	call = 'hand_over' if comes == 'before_the_replay' else 'compare_scopes'
	real = getattr(rv, call)
	def unpacked(*args, **kwargs):
		answer = real(*args, **kwargs) if comes == 'before_the_replay' else None
		vault.write({'new/makefile': 'mm'})
		return answer or real(*args, **kwargs)
	with monkeypatch.context() as patched:
		patched.setattr(rv, call, unpacked)
		vault.backup(('create', 'new/'), out=one_of(('new/makefile', 'new/Makefile')))
	left, = vault.out
	assert comes == 'before_the_replay' or left == 'new/makefile'
	vault.write({left: 'mm2'})
	vault.backup(('create', left), told=[left])


def test_a_name_that_goes_while_the_batch_runs_keeps_its_place_until_its_own_batch(job, monkeypatch, mode):
	# FAILS where a name counts as alone once the other left the monitored folder: the version still held that one, which the next batch then renames with the new one's contents in it
	vault = Vault(job, monkeypatch, mode, {'Makefile': 'M', 'k': 'k'})
	vault.write({'makefile': 'mm', 'k': '2'})
	hand_over = rv.hand_over
	def goes(*args, **kwargs):
		answer = hand_over(*args, **kwargs)
		vault.move('Makefile', 'other')
		return answer
	vault.two = True
	with monkeypatch.context() as patched:
		patched.setattr(rv, 'hand_over', goes)
		vault.backup(('create', 'makefile'), ('modify', 'k'))
	assert vault.newest() == {'Makefile': 'M', 'k': '2'} and vault.told() == {'makefile': 'Makefile'}
	vault.two = False
	vault.backup(('move', 'other', 'Makefile'))


@pytest.mark.parametrize('kind', ['a_file', 'a_folder', 'a_link', 'a_file_moved_there', 'a_folder_moved_there', 'beside_a_new_file'])
def test_a_second_name_that_no_listing_shows_takes_nothing_from_the_one_held(job, monkeypatch, mode, kind):
	# FAILS where a listing of the monitored folder says that a name is alone: this one is away whenever its folder is listed and there whenever it is looked at, and it went over the other
	new = kind == 'beside_a_new_file'
	vault = Vault(job, monkeypatch, mode, {'d/k': 'k', 'x': 'moved', 'xx/a': 'moved a', **({} if new else {'d/report': 'r', 'd/Private/a': 'a', 'd/Private/b': 'b'})})
	if not new:
		vault.chmod('d/Private', 0o700)
		vault.backup(('attrib', 'd/Private/'))
	second = 'd/PRIVATE' if 'folder' in kind else 'd/REPORT'
	if 'moved' in kind:
		source = 'xx' if 'folder' in kind else 'x'
		vault.move(source, second)
		events = ('move', second + '/', source + '/') if 'folder' in kind else ('move', second, source),
	else:
		vault.write({'a_file': {second: 'other'}, 'beside_a_new_file': {second: 'other', 'd/report': 'r'}, 'a_folder': {second + '/a': 'other'}, 'a_link': {second: ('elsewhere',)}}[kind])
		events = ('create', second + '/' if kind == 'a_folder' else second), *([('create', 'd/report')] if new else [])
	if 'folder' in kind:
		vault.chmod(second, 0o777)
	folder, away, hidden = os.path.join(job.monitor, 'd'), os.path.join(os.path.dirname(job.monitor), 'away'), []
	class Listing:
		'''What os.scandir() gives, all of it read by then.'''
		def __init__(self, entries):
			self.entries = iter(list(entries))
		def __iter__(self):
			return self
		def __next__(self):
			return next(self.entries)
		def __enter__(self):
			return self
		def __exit__(self, *error):
			pass
		close = __exit__
	def listing(call):
		def listed(path='.'):
			if isinstance(path, int) or os.path.normpath(path) != folder or not os.path.lexists(os.path.join(job.monitor, second)):
				return call(path)
			hidden.append(path)
			times = os.stat(folder)
			os.rename(os.path.join(job.monitor, second), away)
			try:
				# all of it read while the name is away
				answer = call(path)
				return answer if call is listdir else Listing(answer)
			finally:
				os.rename(away, os.path.join(job.monitor, second))
				# the hiding is the stand-in's own, and leaves the folder's time as it was
				os.utime(folder, ns=(times.st_atime_ns, times.st_mtime_ns))
		return listed
	listdir, scandir = os.listdir, os.scandir
	with monkeypatch.context() as patched:
		patched.setattr(os, 'listdir', listing(listdir))
		patched.setattr(os, 'scandir', listing(scandir))
		assert vault.attempt(*events) is True
	# away as the lines are said too, it has none here: that of its next event, as it comes back
	vault.judged(one_of((second, 'd/Private' if 'folder' in kind else 'd/report')), list(vault.told()))
	assert hidden and (new or second in vault.out)
	vault.write({'d/k': '2'})
	vault.backup(('modify', 'd/k'))
	vault.backup()


@pytest.mark.parametrize('which', ['Makefile', 'makefile'])
def test_of_two_new_names_one_cannot_be_read(job, monkeypatch, mode, which):
	# FAILS: the other was in no version, beside a name of which the vault holds nothing; or the one that cannot be read had a row over the other's entry
	vault = Vault(job, monkeypatch, mode, {'k': 'k'})
	vault.write({'Makefile': 'M', 'makefile': 'mm'})
	other, = {'Makefile', 'makefile'} - {which}
	# as cp fails on a file it may not read: root reads any file, whatever its mode
	refused = 'printf "%s\\n" "cp: cannot open \'$1\' for reading: Permission denied" >&2; exit 1'
	vault.two = True
	with monkeypatch.context() as patched:
		real = rv.copy_command
		patched.setattr(rv, 'copy_command', lambda source, temp: ['sh', '-c', refused, 'cp', source] if os.path.basename(source) == which else real(source, temp))
		for batch in ((('create', 'Makefile'), ('create', 'makefile')), ()):
			vault.backup(*batch)
			assert vault.newest() == {'k': 'k', other: 'M' if other == 'Makefile' else 'mm'}
			manifest = rv.VaultManifest(job.job_vault)
			assert manifest.tracks(other) and not manifest.tracks(which)
			manifest.close()
			# each batch tells of the one that cannot be read, that it cannot be read or that it is left out beside the other, and none of the other
			assert vault.said and all(os.path.join(job.monitor, which) in line for line in vault.said), vault.said
			assert all(LEFT_OUT.fullmatch(line).groups()[1:] == (which, other) for line in vault.said if line.startswith('NOT BACKED UP'))
	vault.two = False
	vault.backup(('modify', which), out={which: other}, told=[which])


@pytest.mark.parametrize('beside', ['a_new_file', 'one_held'])
def test_a_second_name_that_is_a_link_the_vault_refuses_takes_nothing_from_the_other(job, monkeypatch, mode, beside):
	# FAILS: the other left the newest version, and the only line was the link's: what stands at the place of a link that the vault refuses is taken out of the version
	vault = Vault(job, monkeypatch, mode, {'k': 'k', **({'Name': 'N'} if beside == 'one_held' else {})})
	vault.write({'name': ('elsewhere',), **({'Name': 'N'} if beside == 'a_new_file' else {})})
	refuse_copies(monkeypatch, errno.ENAMETOOLONG, lambda text: True)
	vault.backup(*([('create', 'Name')] if beside == 'a_new_file' else []), ('create', 'name'), out={'name': 'Name'}, told=['name'])
	vault.backup()


@pytest.mark.parametrize('away', ['at_the_verification', 'at_none'])
def test_a_folder_that_lost_its_place_as_the_batch_ends_gives_the_other_no_mode(job, monkeypatch, mode, away):
	# FAILS where a folder's mode is given by its name: cc has its mode from the replay, is away as the comparison gives its place to CC, and there again as the folders get their modes
	vault = Vault(job, monkeypatch, mode, {'cc/x': 'x', 'k': 'k'})
	vault.write({'CC/y': 'y'})
	vault.chmod('cc', 0o700)
	compare, settle = rv.compare_scopes, rv.WrittenFolders.settle
	def comparing(found, manifest, version, *args, **kwargs):
		if away == 'at_the_verification' and rv.vault_version_number(os.path.basename(version)) == 1 and os.path.lexists(f'{job.monitor}/cc'):
			vault.move('cc', 'away')
		return compare(found, manifest, version, *args, **kwargs)
	def settling(folders, *args, **kwargs):
		if os.path.lexists(f'{job.monitor}/away'):
			vault.move('away', 'cc')
		return settle(folders, *args, **kwargs)
	with monkeypatch.context() as patched:
		patched.setattr(rv, 'compare_scopes', comparing)
		patched.setattr(rv.WrittenFolders, 'settle', settling)
		assert vault.attempt(('attrib', 'cc/'), ('create', 'CC/')) is True
	# the one left out has its line. Where cc was away it has one or none, as it came back while the batch ended: its own event is the next batch's
	vault.judged(one_of(('cc', 'CC')), None if away == 'at_none' else list(vault.told()))
	assert vault.out == ({'cc': 'CC'} if away == 'at_the_verification' else {'CC': 'cc'})
	vault.backup(('move', 'away/', 'cc/'), ('move', 'cc/', 'away/'), told=[name for name in vault.out if name == 'cc'])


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


@pytest.mark.parametrize('beside', ['alone', 'beside_another_change'])
@pytest.mark.parametrize('second', ['a_new_file', 'a_new_folder', 'a_file_moved', 'a_folder_moved'])
@pytest.mark.parametrize('held', ['Sub', 'Sub/'], ids=['a_file', 'a_folder'])
def test_one_that_goes_by_way_of_other_places_leaves_its_place_to_a_new_one(job, monkeypatch, mode, held, second, beside):
	# FAILS where a line is said as an entry is refused: the batch has no entry of the one held, which still stands in the version then, and holds the new one by its end
	slash = held[3:]
	vault = Vault(job, monkeypatch, mode, {f'Sub{slash}{"k" if slash else ""}': 'S', 'x': 'X', 'y/z': 'Z', 'k': 'k'})
	vault.move('Sub', 'one')
	vault.move('one', 'two')
	vault.remove('two' + slash)
	new = {'a_new_file': ('create', 'sub'), 'a_new_folder': ('create', 'sub/'), 'a_file_moved': ('move', 'sub', 'x'), 'a_folder_moved': ('move', 'sub/', 'y/')}[second]
	if new[0] == 'move':
		vault.move(new[2].rstrip('/'), 'sub')
	else:
		vault.write({'sub': 'new'} if second == 'a_new_file' else {'sub/n': 'new', 'sub/k': 'kk'})
	if beside != 'alone':
		vault.write({'k': '2'})
	vault.backup(('move', 'one' + slash, held), ('move', 'two' + slash, 'one' + slash), ('delete', 'two' + slash), new, *([] if beside == 'alone' else [('modify', 'k')]))
	vault.backup()


@pytest.mark.parametrize('changes', ['its_mode', 'its_contents', 'it_goes', 'it_moves', 'it_is_replaced'])
@pytest.mark.parametrize('kind', ['a_file', 'a_folder'])
def test_what_becomes_of_the_one_left_out_touches_nothing_of_the_one_held(job, monkeypatch, mode, kind, changes):
	# FAILS: a look by the second name finds the first one's entry, which took its mode in every version that shares it, was removed or was renamed. The two have the same contents and times
	slash, inside = ('', '') if kind == 'a_file' else ('/', '/f')
	vault = Vault(job, monkeypatch, mode, {'Name' + inside: 'same', 'k': 'k'}, only_sync_attributes=True)
	vault.write({'name' + inside: 'same'})
	for rel in filter(None, (inside, '/')):
		st = os.lstat(f'{job.monitor}/Name{rel.rstrip("/")}')
		os.utime(f'{job.monitor}/name{rel.rstrip("/")}', ns=(st.st_atime_ns, st.st_mtime_ns))
	vault.backup(('create', 'name' + slash), out={'name': 'Name'}, told=['name'])
	held, modes = vault.inodes(), lambda: {name: stat.S_IMODE(os.lstat(vault.place(name, 'Name')).st_mode) for name in vault.versions()}
	was = set(modes().values())
	if changes == 'its_mode':
		vault.chmod('name', 0o600 if kind == 'a_file' else 0o700)
		events, left = [('attrib', 'name' + slash)], True
	elif changes == 'its_contents':
		vault.write({'name' + inside: 'other'})
		events, left = [('modify', 'name' + inside)], True
	elif changes == 'it_goes':
		vault.remove('name' + slash)
		events, left = [('delete', 'name' + slash)], False
	elif changes == 'it_moves':
		vault.move('name', 'away')
		events, left = [('move', 'away' + slash, 'name' + slash)], False
	else:
		vault.move('name', 'away')
		vault.write({'name': 'a file'})
		events, left = [('move', 'away' + slash, 'name' + slash), ('create', 'name')], True
	vault.write({'k': '2'})
	vault.backup(*events, ('modify', 'k'), out=None if left else {}, told=['name'] if left else [])
	assert {number for number, rel in held.items() if rel != 'k'} <= set(vault.inodes()) and set(modes().values()) == was


def test_a_monitored_folder_that_cannot_be_listed_takes_nothing_from_the_one_held(job, monkeypatch, mode):
	# FAILS where a listing of the monitored folder says which names are there: with none, the second went over the first in the newest version
	vault = Vault(job, monkeypatch, mode, {'d/Makefile': 'M', 'k': 'k'})
	vault.write({'d/makefile': 'mm'})
	failed = []
	def failing(real):
		def call(path='.'):
			if os.path.normpath(path) == os.path.join(job.monitor, 'd'):
				failed.append(path)
				raise OSError(errno.EIO, os.strerror(errno.EIO), path)
			return real(path)
		return call
	with monkeypatch.context() as patched:
		patched.setattr(os, 'scandir', failing(os.scandir))
		patched.setattr(os, 'listdir', failing(os.listdir))
		assert vault.attempt(('create', 'd/makefile')) is True
	assert failed
	vault.judged({'d/makefile': 'd/Makefile'}, None)
	vault.backup()


def test_a_vault_that_lists_names_otherwise_than_they_were_written_makes_no_version_at_a_start(job, monkeypatch, mode):
	# FAILS where a row goes to the entry that is listed in its place whenever the two are alike: a share that keeps every name in lower case (a stand-in: what is made below a version is made so)
	# lists readme for README at each start, so each copied it again
	vault = Vault(job, monkeypatch, mode, {'k': 'k'})
	spelled = vault.folding.spelled
	def lowered(path):
		found = spelled(path)
		if not isinstance(found, str):
			return found
		top, version, below = found.partition(next((part for part in found.split('/') if rv.is_version_folder_name(part)), found))
		return top + version + below.lower()
	monkeypatch.setattr(vault.folding, 'spelled', lowered)
	vault.two = True
	vault.write({'README': 'r', 'Dir/File': 'f', 'k': '2'})
	vault.backup(('create', 'README'), ('create', 'Dir/'), ('modify', 'k'))
	assert vault.newest() == {'readme': 'r', 'dir/file': 'f', 'k': '2'}
	made = vault.versions()
	for _ in range(3):
		vault.backup()
		assert vault.said == []
	assert vault.versions() == made


def test_a_file_that_cannot_be_opened_is_not_taken_for_another_names(job, monkeypatch, mode, capsys):
	# FAILS where a copy that could not be made counts as one that nothing stood at the place of: a share that lists the file under another spelling than was written (as the test above) shows that one there,
	# and the file that only could not be opened had its row taken and was told NOT BACKED UP
	vault = Vault(job, monkeypatch, mode, {'k': 'k'})
	spelled = vault.folding.spelled
	def lowered(path):
		found = spelled(path)
		if not isinstance(found, str):
			return found
		top, version, below = found.partition(next((part for part in found.split('/') if rv.is_version_folder_name(part)), found))
		return top + version + below.lower()
	monkeypatch.setattr(vault.folding, 'spelled', lowered)
	vault.two = True
	vault.write({'README': 'r'})
	vault.backup(('create', 'README'))
	path = os.path.join(job.monitor, 'README')
	opening, refused = rv.Opened.__init__, []
	def refusing(self, at, root):
		if at == path:
			self.fd = None
			refused.append(at)
			raise OSError(errno.EACCES, os.strerror(errno.EACCES), at)
		opening(self, at, root)
	monkeypatch.setattr(rv.Opened, '__init__', refusing)
	vault.write({'README': 'changed'})
	capsys.readouterr()
	vault.backup(('modify', 'README'))
	assert refused and vault.newest() == {'readme': 'r', 'k': 'k'} and [line for line in vault.said if line.startswith('NOT BACKED UP')] == [] and f'UNREADABLE: {path}: ' in capsys.readouterr().out


@pytest.mark.parametrize('beside', ['nothing', 'a_loss'])
@pytest.mark.parametrize('pair', PAIRS)
def test_the_first_start_on_a_vault_of_an_older_release_puts_the_newest_version_right(job, monkeypatch, mode, pair, beside, release_0564):
	# FAILS: both names had a row, so neither was ever left out, and the entry they shared kept the contents of the one written last. No line counts the second one's rows as gone; what that release
	# took out of the version is counted, and so is a file that is gone
	first, second = planted('Name', PAIRS[pair][0])[0], planted('name', PAIRS[pair][1])
	vault = Vault(job, monkeypatch, mode, {**first, 'k': 'k', 'l': 'l'})
	vault.write(second[0])
	check_the_versions_made_since(monkeypatch, vault)
	with vault.older_release(release_0564):
		assert vault.attempt(('create', second[1])) is True
	newest = os.path.join(job.job_vault, vault.versions()[-1])
	# of a folder and a file or a link the one that came last is there, under its own name
	held, = {'Name', 'name'} & set(os.listdir(newest))
	other, = {'Name', 'name'} - {held}
	if beside == 'a_loss':
		os.unlink(os.path.join(newest, 'k'))
	# what each version reads before this program first runs on the vault: that start must change none of them
	vault.first.update((name, vault.read(name)) for name in vault.versions())
	manifest = rv.VaultManifest(job.job_vault)
	assert manifest.tracks('Name') and manifest.tracks('name')
	gone = sorted(path for (path,) in manifest.conn.execute('SELECT path FROM entries') if not (path + '/').startswith(other + '/') and not os.path.lexists(os.path.join(newest, path)))
	manifest.close()
	assert (beside == 'a_loss') == ('k' in gone)
	vault.lines.clear()
	vault.two = True
	vault.backup()
	lost = f'{len(gone)} entr{"y" if len(gone) == 1 else "ies"} of {os.path.basename(newest)}, {min(gone, default="")} the first, {"is" if len(gone) == 1 else "are"} gone from {job.job_vault}: '
	assert [line[:len(lost)] for line in vault.lines if ' gone from ' in line] == [lost] * bool(gone)
	vault.out, vault.two = {other: held}, False
	assert vault.told() == vault.out
	vault.right()
	made = vault.versions()
	vault.backup()
	assert vault.versions() == made
	held += '/' if stat.S_ISDIR(os.lstat(os.path.join(job.monitor, held)).st_mode) else ''
	vault.remove(held)
	vault.backup(('delete', held), out={})


def test_nested_pairs_of_an_older_release_are_each_told_once(job, monkeypatch, mode):
	# FAILS as the one above, two such names in one and in two folders of such names
	vault = Vault(job, monkeypatch, mode, {'P/Q/r': '1', 'P/Q/s': '2', 'P/m': '3', 'k': 'k', 'z/A': 'zA'})
	with vault.older_release():
		vault.write({'p/q/r': 'x1', 'P/q/R': 'x2', 'P/Q/R': 'x3', 'p/M': 'x4', 'z/a': 'za'})
		vault.backup(('create', 'p/'), ('create', 'P/q/'), ('create', 'P/Q/R'), ('create', 'z/a'))
		vault.move('z', 'y')
		vault.backup(('move', 'y/', 'z/'))
	vault.backup(out=one_of(('P', 'p'), ('P/Q', 'P/q'), ('P/Q/r', 'P/Q/R'), ('y/a', 'y/A')))
	made = vault.versions()
	vault.backup()
	assert vault.versions() == made


@pytest.mark.parametrize('pair', PAIRS)
@pytest.mark.parametrize('names', [('Name', 'name'), ('caf\u00e9', 'cafe\u0301')], ids=['case', 'an_accent'])
def test_after_a_return_to_an_older_release_one_start_puts_the_newest_version_right(job, monkeypatch, mode, pair, names, release_0564):
	kinds = kinds_of(pair, names)
	(first, _), (second, two) = planted(names[0], kinds[0]), planted(names[1], kinds[1])
	vault = Vault(job, monkeypatch, mode, {**first, 'k': 'k'}, one_name=by_case_and_accents)
	vault.write(second)
	vault.backup(('create', two), out={names[1]: names[0]}, told=[names[1]])
	check_the_versions_made_since(monkeypatch, vault)
	with vault.older_release(release_0564):
		assert vault.attempt() is True
		vault.write({'k': '2'})
		assert vault.attempt(('modify', 'k')) is True
	# what each version reads before this program runs on the vault again: its start must change none of them
	vault.first.update((name, vault.read(name)) for name in vault.versions())
	vault.backup(out=one_of(names))
	made = vault.versions()
	vault.backup()
	assert vault.versions() == made


def test_a_second_name_beside_the_folder_of_a_disk_that_is_not_mounted_waits(job, monkeypatch, mode):
	# pins that the version holds what the disk held for as long as its empty folder is there, and that the second name is the one held once that goes
	disk = os.path.join(job.monitor, 'disk')
	os.mkdir(disk)
	without = _real_table()
	table = [[*without, (disk, _fake_disk('disk'))]]
	monkeypatch.setattr(rv, 'read_mount_table', lambda: list(table[0]))
	vault = Vault(job, monkeypatch, mode, {'disk/f': 'on the disk', 'k': 'k'})
	vault.two = True
	os.rename(disk, f'{job.monitor}.away')
	os.mkdir(disk)
	table[0] = without
	vault.write({'Disk/g': 'new', 'k': '2'})
	for events in ([('create', 'Disk/'), ('modify', 'k')], []):
		vault.backup(*events)
		assert vault.newest() == {'disk/f': 'on the disk', 'k': '2'} and vault.told() == {'Disk': 'disk'}
	os.rmdir(disk)
	vault.backup(('delete', 'disk/'))
	assert vault.newest() == {'Disk/g': 'new', 'k': '2'}
	os.rename(f'{job.monitor}.away', disk)
	table[0] = [*without, (disk, _fake_disk('disk'))]
	vault.backup()
	assert vault.newest() == {'Disk/g': 'new', 'k': '2'} and vault.told() == {'disk': 'Disk'}


# ---- what the change list tells


# {what changes below a folder renamed in case alone, of a tree Photos/{a, x, s/b}, f and g/h: its events, each rel below the folder starting with @/}
WITHIN = {'nothing': [], 'a_delete': [('delete', '@/x')], 'a_folder_deleted': [('delete', '@/s/b'), ('delete', '@/s/')], 'a_create': [('create', '@/new')], 'a_folder_made': [('create', '@/n/'), ('create', '@/n/new')],
	'a_change': [('modify', '@/a')], 'a_move_within': [('move', '@/y', '@/x')], 'a_folder_moved_within': [('move', '@/t/', '@/s/')], 'a_move_out': [('move', 'x', '@/x')], 'a_move_in': [('move', '@/f', 'f')],
	'a_folder_moved_in': [('move', '@/g/', 'g/')], 'a_move_over_another': [('move', '@/a', '@/x')], 'a_name_taken_anew': [('move', '@/y', '@/x'), ('create', '@/x')],
	'a_move_within_and_a_write': [('move', '@/y', '@/x'), ('modify', '@/y')], 'a_move_over_another_and_a_write': [('move', '@/a', '@/x'), ('modify', '@/a')], 'a_file_made_and_deleted': [('create', '@/new'), ('delete', '@/new')],
	'all_of_it_deleted': [('delete', '@/s/b'), ('delete', '@/s/'), ('delete', '@/a'), ('delete', '@/x')], 'a_folder_in_it_renamed_in_case_and_a_delete': [('move', '@/S/', '@/s/'), ('delete', '@/S/b')],
	'each_in_it_renamed_in_case': [('move', '@/s/B', '@/s/b'), ('move', '@/S/', '@/s/'), ('move', '@/A', '@/a')],
	'another_folder_made_and_deleted': [('create', 'Albums/x'), ('delete', 'Albums/x'), ('delete', 'Albums/')]}


def as_the_list_tells(rows: list, before: dict, after: dict) -> dict:
	'''What the version before, {rel: text} with None for a folder, becomes by the rows of the next one's change list, each (event, rel, the rel it moved from): its entries are those of after wherever a row says that one was made or changed.'''
	told, ever = dict(before), set(before)
	at = lambda rel, tree: {name: tree.pop(name) for name in list(tree) if (name + '/').startswith(rel.rstrip('/') + '/')}
	for event, rel, source in rows:
		assert event != 'delete' or rel.rstrip('/') in ever, 'the delete of what was never there'
		moved = at(source, told) if event == 'move' else {}
		at(rel, told) if event in ('move', 'delete') else None
		told.update({rel.rstrip('/') + name[len(source.rstrip('/')):]: text for name, text in moved.items()} if event == 'move' else {} if event == 'delete' else {name: text for name, text in after.items() if name == rel.rstrip('/')})
		ever.update(told)
	return told


@pytest.mark.parametrize('when', ['before_the_rename', 'after_it'])
@pytest.mark.parametrize('change', WITHIN)
@pytest.mark.parametrize('vault_of', ['casefold', *SHARES, 'ordinary'])
def test_the_change_list_tells_all_that_a_version_changed_as_a_folder_is_renamed_in_case(job, monkeypatch, vault_of, change, when):
	# FAILS: such a rename is a copy of what the folder holds by then, so what was deleted in it after the rename was in no row
	vault = Vault(job, monkeypatch, vault_of if vault_of in SHARES else 'casefold', {'Photos/a': 'a', 'Photos/x': 'x', 'Photos/s/b': 'b', 'f': 'f', 'g/h': 'h', 'k': 'k'}, one_name=by_case if vault_of != 'ordinary' else lambda name: name)
	def happens(top):
		events = [(event, *(rel.replace('@', top) for rel in rels)) for event, *rels in WITHIN[change]]
		for event, rel, *source in events:
			if event == 'move':
				vault.move(source[0].rstrip('/'), rel.rstrip('/'))
			elif event == 'delete':
				vault.remove(rel) if not rel.endswith('/') else os.rmdir(os.path.join(job.monitor, rel))
			else:
				vault.write({rel: 'new ' + rel[len(top):]})
		return events
	before, events = vault.texts(), happens('Photos') if when == 'before_the_rename' else []
	vault.move('Photos', 'photos')
	events.append(('move', 'photos/', 'Photos/'))
	events += happens('photos') if when == 'after_it' else []
	vault.backup(*events)
	assert as_the_list_tells(vault.rows(), before, vault.texts()) == vault.texts(), vault.rows()


@pytest.mark.parametrize('goes', ['its_folder', 'its_file'])
@pytest.mark.parametrize('mode', ['casefold', *SHARES])
def test_the_change_list_names_each_entry_of_a_folder_that_takes_the_place_of_one_that_went(job, monkeypatch, mode, goes):
	# FAILS where the folder alone is compared: its copy brought the files in, and the list had no row of them, so its history counted none
	held = {'Sub/k': 'k'} if goes == 'its_folder' else {'Sub': 'a file'}
	vault = Vault(job, monkeypatch, mode, {**held, 'k': 'k'})
	vault.write({'sub/l': 'l', 'sub/d/m': 'm'})
	vault.backup(('create', 'sub/'), out={'sub': 'Sub'}, told=['sub'])
	before = vault.texts()
	vault.remove('Sub/' if goes == 'its_folder' else 'Sub')
	vault.backup(*([('delete', 'Sub/k'), ('delete', 'Sub/')] if goes == 'its_folder' else [('delete', 'Sub')]), out={})
	assert as_the_list_tells(vault.rows(), before, vault.texts()) == vault.texts(), vault.rows()


@pytest.mark.parametrize('comes', [None, 'ReadMe'], ids=['nothing', 'a_third_name'])
@pytest.mark.parametrize('mode', ['casefold', *SHARES])
def test_the_change_list_tells_that_an_entry_renamed_in_case_is_gone(job, monkeypatch, mode, comes):
	# pins the rows of a rename whose new name is gone by its batch, as on an ordinary vault, and that a third name in its place is told as itself: the monitored folder is ahead, the new name gone again, with nothing in its place or another file
	vault = Vault(job, monkeypatch, mode, {'readme': 'r', 'other': 'o', 'k': 'k'})
	vault.remove('readme')
	if comes:
		vault.move('other', comes)
	vault.backup(('move', 'README', 'readme'), *([('move', comes, 'other')] if comes else []))
	# (what stands in the third name's way at its own move goes at the verification alone)
	assert set(vault.rows()) == {('move', 'README', 'readme'), ('delete', 'README', None), *([('delete', 'other', None), ('create', comes, None)] if comes else [])}


# ---- what it costs


class Asked:
	'''How often each function named is called while the block runs, and what compare_entry() was asked of, as rels of the monitored folder.'''

	def __init__(self, vault, *functions):
		self.vault, self.functions, self.calls, self.compared = vault, functions, Counter(), set()

	def __enter__(self):
		self.patched = self.vault.monkeypatch.context()
		patch = self.patched.__enter__()
		for owner, name in self.functions:
			patch.setattr(owner, name, self.counted(name, getattr(owner, name)))
		compare = rv.compare_entry
		patch.setattr(rv, 'compare_entry', lambda entry, *args, **kwargs: self.compared.add(os.path.relpath(entry, self.vault.job.monitor)) or compare(entry, *args, **kwargs))
		return self

	def counted(self, name, real):
		def call(*args, **kwargs):
			self.calls[name] += 1
			return real(*args, **kwargs)
		return call

	def __exit__(self, *error):
		return self.patched.__exit__(*error)


def test_a_name_that_comes_and_goes_beside_one_held_compares_neither_folder(job, monkeypatch, mode):
	# FAILS: the folder held was compared whole at each such batch, a million looks for a million files; and with a third name the one left out is walked
	vault = Vault(job, monkeypatch, mode, {'Sub/k': 'k', 'Sub/l': 'l', 'k': 'k'})
	walks = [(rv, 'iter_tree_entries')]
	def comes_and_goes(name, *more):
		vault.write({name + '/': None})
		vault.remove(name + '/')
		with Asked(vault, *walks) as asked:
			vault.backup(('create', name + '/'), ('delete', name + '/'), *more)
		assert not {'Sub/k', 'Sub/l'} & asked.compared and not asked.calls, (asked.compared, asked.calls)
	comes_and_goes('sub')
	assert len(vault.versions()) == 1
	vault.write({'k': '2'})
	comes_and_goes('sub', ('modify', 'k'))
	vault.write({'sub/m': 'm', 'sub/n': 'n'})
	vault.backup(('create', 'sub/'), out={'sub': 'Sub'}, told=['sub'])
	comes_and_goes('SUB')


def test_one_of_two_names_that_the_server_tells_apart_goes_and_the_other_is_not_compared(job, monkeypatch, mode):
	# FAILS where a name the same by its letters() is looked at though the version holds it: strasse/ is another folder to this server, compared whole at each batch in which straße goes
	vault = Vault(job, monkeypatch, mode, {'stra\u00dfe': 'a file', 'strasse/k': 'k', 'k': 'k'}, one_name=by_lower_case)
	vault.remove('stra\u00dfe')
	with Asked(vault) as asked:
		vault.backup(('delete', 'stra\u00dfe'))
	assert asked.compared <= {'k'}


def test_a_folder_renamed_while_another_of_its_name_changes_is_no_copy_and_no_version_goes_for_it(job, monkeypatch, mode):
	# FAILS: every entry of a batch below either of two names was left to the comparison, so the rename was a copy of the whole folder, and versions went for its size
	vault = Vault(job, monkeypatch, mode, {**{f'Photos/{n}': f'{n}' + 'x' * 60000 for n in range(20)}, 'k': 'k'}, backup_size_limit='2MiB')
	vault.write({'PHOTOS/z': 'z'})
	vault.backup(('create', 'PHOTOS/'), out={'PHOTOS': 'Photos'}, told=['PHOTOS'])
	vault.write({'k': '2'})
	vault.backup(('modify', 'k'))
	held, made = set(vault.inodes()), vault.versions()
	vault.move('Photos', 'album')
	vault.write({'PHOTOS/z': 'zz'})
	vault.backup(('move', 'album/', 'Photos/'), ('modify', 'PHOTOS/z'), out={})
	assert held <= set(vault.inodes()) and vault.versions()[:-1] == made


@pytest.mark.parametrize('names', [{'Photos': 'photos', 'Photos/s': 'photos/S', 'Photos/a': 'photos/A', 'readme': 'README'}, {'Photos': 'PHOTOS', 'readme': 'Readme'},
	{'Photos/s': 'Photos/S'}, {'caf\u00e9': 'cafe\u0301', 'caf\u00e9/\u2764\ufe0f': 'cafe\u0301/\u2764'}], ids=['at_each_level', 'at_the_top', 'below_the_top', 'in_how_it_is_written'])
def test_a_rename_in_case_alone_copies_nothing_and_no_version_goes_for_its_size(job, monkeypatch, mode, names):
	# FAILS: each entry was copied anew, and versions went to make room for them under a Backup Size Limit
	if '\u2764' in ''.join(names):
		by_number_alone(mode)
	big = lambda text: text + 'x' * 60000
	tree = {**{f'Photos/{n}': big(str(n)) for n in range(15)}, 'Photos/a': big('a'), 'Photos/s/b': big('b'), 'readme': big('r'), 'caf\u00e9/c': big('c'), 'caf\u00e9/\u2764\ufe0f': big('h'), 'k': 'k'}
	vault = Vault(job, monkeypatch, mode, tree, one_name=by_case_and_accents, backup_size_limit='2MiB')
	vault.write({'k': '2'})
	vault.backup(('modify', 'k'))
	held, made = set(vault.inodes()), vault.versions()
	events = []
	for source, target in names.items():
		# each as it is named by then
		source = os.path.join(names.get(os.path.dirname(source), os.path.dirname(source)), os.path.basename(source))
		slash = '/' if os.path.isdir(os.path.join(job.monitor, source)) else ''
		vault.move(source, target)
		events.append(('move', target + slash, source + slash))
	vault.backup(*events)
	assert set(vault.inodes()) == held and vault.versions()[:-1] == made


def test_a_move_onto_a_name_takes_no_old_copy_from_a_folder_of_that_name(job, monkeypatch):
	# FAILS where every move's new name is looked up as its old copies' place: big is moved by a delete and a create, as to another watch, and another folder is renamed big in the same batch
	vault = Vault(job, monkeypatch, 'casefold', {'P/big/file': 'x' * 5000, 's/other': 'o', 'N/x': 'x', 'Q/x': 'x', 'k': 'k'})
	held = {number for number, rel in vault.inodes().items() if rel == 'P/big/file'}
	vault.move('P/big', 'N/big')
	vault.move('s', 'Q/big')
	vault.backup(('delete', 'P/big/'), ('create', 'N/big/'), ('move', 'Q/big/', 's/'))
	assert held == {number for number, rel in vault.inodes().items() if rel == 'N/big/file'}


def test_many_spellings_of_one_name_cost_some_looks_each(job, monkeypatch):
	# FAILS: each was weighed against each other, 16 million queries for 2,000 of them
	vault = Vault(job, monkeypatch, 'casefold', {'k': 'k'})
	names = [''.join(letter.upper() if number >> at & 1 else letter for at, letter in enumerate('spellings')) for number in range(300)]
	vault.write({name: name for name in names})
	looks = (rv.VaultManifest, 'tracks'), (rv, 'listed_name')
	listed, listdir = [], os.listdir
	monkeypatch.setattr(os, 'listdir', lambda path='.': listed.append(os.fspath(path)) or listdir(path))
	for events in ([('create', name) for name in names], [('modify', name) for name in names], []):
		listed.clear()
		with Asked(vault, *looks) as asked:
			vault.backup(*events, out=one_of(names))
		assert max(asked.calls.values()) <= 15 * len(names), asked.calls
		# the names a batch met share a listing of the monitored folder, one as the names alike are sought, one as the lines are said, and one of a batch as names that the version has not are looked for by another spelling: never one a name
		assert listed.count(job.monitor) <= 2 + bool(events)
	assert len(vault.versions()) <= 3


def test_a_changed_file_of_a_vault_that_folds_costs_no_listing_of_the_version(job, monkeypatch):
	vault = Vault(job, monkeypatch, 'casefold', {**{f'd/{n}': 'x' for n in range(20)}, 'k': 'k'})
	vault.write({f'd/{n}': 'xy' for n in range(20)})
	with Asked(vault, (rv, 'listed_name')) as asked:
		vault.backup(*(('modify', f'd/{n}') for n in range(20)))
	assert asked.calls == {}
	# a new one lists nothing where nothing stands
	vault.write({f'd/new{n}': 'x' for n in range(20)})
	listed, scandir, looked, forced, kind, there_now = [], os.scandir, Counter(), Counter(), rv.kind_in_version, rv.there_now
	with monkeypatch.context() as patched:
		patched.setattr(os, 'scandir', lambda path='.': listed.append(listed_folder(path)) or scandir(path))
		patched.setattr(rv, 'kind_in_version', lambda path, *args, **kwargs: looked.update(re.findall('/V2--[^/]*/d/(new.*)', path)) or kind(path, *args, **kwargs))
		patched.setattr(rv, 'there_now', lambda path, *args: forced.update(re.findall('/V[12]--[^/]*/d/(new.*)', path)) or there_now(path, *args))
		assert vault.attempt(*(('create', f'd/new{n}') for n in range(20))) is True
	newest = os.path.join(job.job_vault, vault.versions()[-1])
	assert listed.count(newest + '/d') <= 3
	# one look as the copy is queued; the one as it is put in place, which the placing itself goes by, is a forced one, as those before a write are
	assert {looked[f'new{n}'] for n in range(20)} == {1} and {forced[f'new{n}'] for n in range(20)} == {3}
	vault.judged(None, ())


def test_two_names_an_older_release_told_apart_stay_on_a_vault_that_tells_them_apart(job, monkeypatch, mode):
	# pins that a name with a row asks nothing: straße and strasse are two names to this server, and both were held before the second of two such names was left out
	vault = Vault(job, monkeypatch, mode, {'stra\u00dfe/k': 'k', 'k': 'k'}, one_name=by_lower_case)
	vault.write({'strasse/k': 'other'})
	with vault.older_release():
		vault.backup(('create', 'strasse/'))
	vault.backup()
	asked, listed_name = [], rv.listed_name
	monkeypatch.setattr(rv, 'listed_name', lambda folder, name: asked.append(name) or listed_name(folder, name))
	vault.write({'stra\u00dfe/k': 'k2', 'strasse/l': 'l'})
	vault.backup(('modify', 'stra\u00dfe/k'), ('create', 'strasse/l'))
	# only the new file, which has no row, is asked about
	assert set(asked) == {'l'}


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


def test_what_a_look_finds_below_a_link_is_no_entry_of_the_version(tmp_path, monkeypatch):
	# pins that a name is another's only in a real folder of the version: what stands behind a link of the monitored folder's is nobody's place there; and that one found where nothing tells whose it is is never its own
	version, elsewhere = tmp_path / 'vault' / 'V1--new', tmp_path / 'vault' / 'elsewhere'
	for folder in (version / 'Sub', elsewhere):
		folder.mkdir(parents=True)
		(folder / 'X').write_text('x')
	(version / 'link').symlink_to('../elsewhere')
	(version / '\u2764\ufe0f').write_text('h')
	Folding(monkeypatch, str(tmp_path / 'vault'), 'casefold', by_case_and_accents)
	assert [rv.listed_name(str(version / folder), 'x') for folder in ('Sub', 'link', 'gone')] == ['X', None, None]
	assert rv.listed_name(str(version), '\u2764') == '\u2764\ufe0f'
	# two names of one file, as whoever links a vault's equal files leaves them, have one number
	os.link(version / 'Sub' / 'X', version / 'Sub' / 'a.txt')
	os.link(version / 'Sub' / 'X', version / 'Sub' / 'b.txt')
	assert [rv.listed_name(str(version / 'Sub'), name) for name in ('x', 'A.TXT', 'B.TXT', 'b.txt')] == ['X', 'a.txt', 'b.txt', 'b.txt']
	# a share's client can number an entry anew under each name
	monkeypatch.setattr(rv, 'lstat_in_version', lambda path: os.lstat('/'))
	assert [rv.listed_name(str(version / 'Sub'), 'x'), rv.listed_name(str(version), '\u2764')] == ['X', rv.UNTOLD_NAME]


@pytest.mark.parametrize('event', ['create', 'modify'])
def test_a_file_in_a_folder_whose_name_the_vault_cannot_store_is_left_out_and_the_rest_is_backed_up(job, monkeypatch, event):
	# FAILS where each folder above it is looked at in the version, the one that the version leaves out among them: a vault that cannot take such a name answers that look with an error
	monkeypatch.setenv('REVERB_VIEW_GROUND_TRUTH', '0')
	# the folder of a systemd unit, whose name holds a backslash, which a Windows share mounted without posix refuses in any call: EINVAL
	name = 'dev-disk-by\\x2did.device.wants'
	disk = rv.unstoring_disk
	monkeypatch.setattr(rv, 'unstoring_disk', lambda table, places, types=None: ('/srv/share', 'smb3') if types is rv.RESERVED_ASKED else disk(table, places, **({} if types is None else {'types': types})))
	vault = Vault(job, monkeypatch, 'casefold', {'system/a.service': 'a', 'k': 'k'})
	top = os.path.realpath(job.vault) + '/'
	def refusing(call):
		def asked(path='.', *args, **kwargs):
			if isinstance(path, (str, bytes)) and '\\' in os.fsdecode(path) and (kwargs.get('dir_fd') is not None or os.path.abspath(os.fsdecode(path)).startswith(top)):
				raise OSError(errno.EINVAL, os.strerror(errno.EINVAL), path)
			return call(path, *args, **kwargs)
		return asked
	for function in ('lstat', 'stat', 'mkdir', 'open', 'listdir', 'scandir'):
		monkeypatch.setattr(os, function, refusing(getattr(os, function)))
	vault.write({f'system/{name}/x.mount': 'x', 'k': 'k2'})
	vault.said.clear()
	assert vault.attempt((event, f'system/{name}/x.mount'), ('modify', 'k')) is True
	with open(os.path.join(rv.list_versions(job.job_vault)[-1].path, 'k')) as f:
		assert f.read() == 'k2'
	assert any(line.startswith('NOT BACKED UP: ') for line in vault.said), vault.said


def test_no_name_is_looked_for_behind_a_link_in_the_place_of_a_folder_above_it(job, monkeypatch):
	# FAILS where the folder that is listed is looked at alone, not those above it: D has its row yet and is a link by now, to itself or to a folder that holds another name
	version, outside = os.path.join(job.job_vault, version_name(1)), os.path.join(job.root, 'outside')
	os.makedirs(os.path.join(outside, 'sub'))
	os.makedirs(version)
	with open(os.path.join(outside, 'sub', 'F'), 'w') as f:
		f.write('elsewhere')
	os.symlink('D', os.path.join(version, 'D'))
	os.symlink(outside, os.path.join(version, 'E'))
	Folding(monkeypatch, os.path.realpath(job.root), 'casefold')
	manifest = rv.VaultManifest(job.job_vault)
	manifest.begin()
	for folder in ('D/', 'D/sub/', 'E/', 'E/sub/'):
		manifest.add(folder)
	assert [manifest.held_as(version, rel) for rel in ('D/sub/f', 'E/sub/f')] == ['D/sub/f', 'E/sub/f']
	manifest.rollback()
	manifest.close()


def test_a_copy_whose_folder_became_a_link_has_nothing_looked_at_or_removed_behind_it(job, monkeypatch):
	# D, above the place of a new copy, is a link: where the vault takes two names for one the place is asked for the name that stands there, and never through the link, where another name than the copy's is
	outside = os.path.join(job.root, 'outside')
	version = os.path.join(job.job_vault, version_name(1))
	os.makedirs(os.path.join(outside, 'E'))
	os.makedirs(version)
	os.symlink(outside, os.path.join(version, 'D'))
	with open(os.path.join(outside, 'E', 'A'), 'w') as f:
		f.write('not the copy')
	seed_monitor(job, {'a': 'a'})
	asked, listed_name = [], rv.listed_name
	monkeypatch.setattr(rv, 'listed_name', lambda *args: asked.append(args) or listed_name(*args))
	Folding(monkeypatch, os.path.realpath(job.root), 'casefold')
	manifest = rv.VaultManifest(job.job_vault)
	manifest._folds = True
	manifest.begin()
	manifest.add('D/E/a', dirty=True)
	writer = rv.TreeWriter(version)
	writer.vault_names = SimpleNamespace(second=set())
	copies = ended_copies(job, [(os.path.join(job.monitor, 'a'), os.path.join(version, 'D/E/a'), 'a')])
	assert rv.finish_copies(copies, manifest, version, job.job_name, writer=writer) == []
	assert not manifest.tracks('D/E/a') and asked == [] and writer.vault_names.second == set()
	manifest.rollback()
	manifest.close()
	assert os.listdir(os.path.join(outside, 'E')) == ['A']


def test_two_names_left_out_for_one_cause_have_one_line(job, monkeypatch):
	# FAILS where each has its own: both were refused beside others in p, and p itself lost its place to P since
	for name in ('A', 'B'):
		os.makedirs(os.path.join(job.monitor, 'p'), exist_ok=True)
		with open(os.path.join(job.monitor, 'p', name), 'w') as f:
			f.write(name)
	os.makedirs(job.job_vault)
	said = []
	monkeypatch.setattr(rv, 'job_log', lambda name, text: said.append(text))
	names = rv.VaultNames(job.job_vault, False, manifest=SimpleNamespace(folds=True, held_as=lambda version, rel: 'P' + rel[1:]), monitor_path=job.monitor, job_name=job.job_name)
	names.second.update(('p/A', 'p/B'))
	names.say_second()
	line, = said
	assert LEFT_OUT.fullmatch(line).groups() == (os.path.join(job.monitor, 'p/A'), 'p', 'P')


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
	assert rv.put_back_forward_links(str(previous), str(tree), manifest, SimpleNamespace(require=lambda: None, vault_tell=None))
	assert listed == [str(tree), str(tree / 'd')]
	assert [os.readlink(previous / rel) for rel in rows] == [rv.forward_text(rel, 'V2--new') for rel in rows]


@pytest.mark.parametrize('listing', ['as_a_name_is_written', 'as_the_version_is_swept'])
def test_a_listing_that_fails_fails_the_attempt_and_every_version_stays(job, monkeypatch, listing):
	# FAILS where it reads as a listing of nothing: a listing that fails (EIO) says nothing of a name, so the attempt fails, and the next one goes on: whose entry stands where a new name is
	# to be written, and whether what no row names there is another name's
	vault = Vault(job, monkeypatch, 'casefold', {'caf\u00e9/k': 'k', 'r': 'r'}, one_name=by_case_and_accents)
	vault.write({'cafe\u0301/': None, 'r': 'r2'})
	call = 'scandir' if listing == 'as_a_name_is_written' else 'listdir'
	failing, real = [], getattr(os, call)
	def lists(path='.'):
		# once, and not before the batch has made its version
		if not failing and rv.vault_version_number(os.path.basename(os.fspath(path))) == 1:
			failing.append(path)
			raise OSError(errno.EIO, os.strerror(errno.EIO), path)
		return real(path)
	with monkeypatch.context() as patched:
		patched.setattr(os, call, lists)
		with pytest.raises(rv.VersionLookError):
			vault.attempt(('create', 'cafe\u0301/'), ('modify', 'r'))
	assert failing
	vault.backup(out={'cafe\u0301': 'caf\u00e9'})


def test_a_listing_of_the_version_before_that_fails_fails_the_look_at_its_link(tmp_path, monkeypatch):
	# FAILS where it reads as a listing of nothing: a link found under another name than its own was then no forward link, and the change there was recorded nowhere
	writer, previous, _ = a_writer(tmp_path, {'Sub': None})
	Folding(monkeypatch, str(tmp_path / 'vault'), 'casefold')
	def failing(path='.'):
		raise OSError(errno.EIO, os.strerror(errno.EIO), path)
	monkeypatch.setattr(os, 'scandir', failing)
	assert writer.forwards('Sub') == 'Sub'
	with pytest.raises(rv.VersionLookError):
		writer.forwards('SUB')


def test_a_vault_that_tells_the_cases_apart_is_asked_nothing_but_once_an_open(job, monkeypatch):
	# pins the cost: one lstat for each open of the database, for the name that only a vault that takes the two for one finds; no look at an entry's name in no batch, no row asked for besides
	def unasked(*args, **kwargs):
		raise AssertionError('asked')
	for owner, name in ((rv.VaultNames, 'second_name'), (rv.VaultManifest, 'held_as'), (rv, 'listed_name'), (rv, 'with_names_alike'), (rv, 'as_listed')):
		monkeypatch.setattr(owner, name, unasked)
	asked, looked, opened, really_opened = [], os.lstat, [], rv.VaultManifest._open
	monkeypatch.setattr(os, 'lstat', lambda path, *args, **kwargs: (asked.append(path) if os.path.basename(os.fspath(path)) == rv.MANIFEST_FILE_NAME.upper() else None) or looked(path, *args, **kwargs))
	monkeypatch.setattr(rv.VaultManifest, '_open', lambda manifest: opened.append(manifest) or really_opened(manifest))
	askers, looks_up, tells_listed = set(), rv.VaultManifest.lookup, rv.listed_in_version
	monkeypatch.setattr(rv.VaultManifest, 'lookup', lambda manifest, rel: askers.add(sys._getframe(1).f_code.co_name) or looks_up(manifest, rel))
	monkeypatch.setattr(rv, 'listed_in_version', lambda *args: askers.add(sys._getframe(1).f_code.co_name) or tells_listed(*args))
	at = lambda rel: os.path.join(job.monitor, rel)
	def put(rel, text):
		os.makedirs(os.path.dirname(at(rel)), exist_ok=True)
		with open(at(rel), 'w', encoding='utf-8') as f:
			f.write(text)
	for rel in ('Makefile', 'Sub/file', 'sub/file'):
		put(rel, rel)
	assert run_do_backup(job, OrderedDict(), {}) is True
	put('makefile', 'mm')
	os.rename(at('Makefile'), at('MAKEFILE'))
	os.chmod(at('Sub'), 0o700)
	askers.clear()
	assert attempt_events(job, [(False, 'create', 'makefile', None), (False, 'move', 'MAKEFILE', 'Makefile'), (True, 'attrib', 'Sub', None)]) is True
	assert not askers & {'settle', 'untracked_folder_above'}
	# a move that the replay does not apply: its source is not in the version, and its folder moved on
	put('dir/new', 'n')
	assert attempt_events(job, [(True, 'create', 'dir', None)]) is True
	put('dir/unseen', 'u')
	os.rename(at('dir/unseen'), at('dir/moved'))
	os.rename(at('dir'), at('Dir2'))
	assert attempt_events(job, [(False, 'move', 'dir/moved', 'dir/unseen'), (True, 'move', 'Dir2', 'dir')]) is True
	# one over another, whose old copy is linked in with no look at its place
	os.replace(at('Sub/file'), at('sub/file'))
	assert run_do_backup(job, OrderedDict(), {}) is True
	assert not askers & {'old_copy', 'old_place'}
	assert len(asked) == len(opened) == 5
	newest = max(filter(rv.is_version_folder_name, os.listdir(job.job_vault)), key=rv.vault_version_number)
	assert sorted(os.listdir(os.path.join(job.job_vault, newest))) == ['Dir2', 'MAKEFILE', 'Sub', 'makefile', 'sub']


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
	vault.chmod('Sub', 0o700)
	return ('modify', 'sub/k'), ('modify', 'Sub/d/l'), ('create', 'Sub/K'), ('attrib', 'Sub/')


def the_first_of_two_folders(vault):
	vault.write({'Sub/k': 'kk', 'Sub/d/l': 'l'})
	vault.backup(('create', 'Sub/'), out={'Sub': 'sub'}, told=['Sub'])
	vault.remove('sub/')
	vault.out = {}
	return ('delete', 'sub/k'), ('delete', 'sub/d/m'), ('delete', 'sub/d/'), ('delete', 'sub/')


def two_that_change_places(vault):
	vault.write({'CC/z': 'z'})
	vault.backup(('create', 'CC/'), out={'CC': 'cc'}, told=['CC'])
	vault.move('cc', 't')
	vault.move('CC', 'cc')
	vault.move('t', 'CC')
	vault.out = one_of(('cc', 'CC'))
	return ('move', 't/', 'cc/'), ('move', 'cc/', 'CC/'), ('move', 'CC/', 't/')


def a_name_taken_anew(vault):
	vault.move('cc', 'CC')
	vault.move('readme', 'README')
	vault.write({'cc/a': 'new', 'cc/x': 'x', 'readme': 'new'})
	vault.out = one_of(('cc', 'CC'), ('readme', 'README'))
	return ('move', 'CC/', 'cc/'), ('create', 'cc/'), ('move', 'README', 'readme'), ('create', 'readme')


def in_case_beside_a_third(vault):
	vault.write({'CC/z': 'z'})
	vault.backup(('create', 'CC/'), out={'CC': 'cc'}, told=['CC'])
	vault.move('cc', 'Cc')
	vault.out = one_of(('CC', 'Cc'))
	return ('move', 'Cc/', 'cc/'),


def two_new_ones(vault):
	vault.write({'New': 'N', 'new': 'n', 'x/New': 'N', 'x/new': 'n', 'x/Sub/k': 'k', 'x/sub/l': 'l'})
	vault.out = one_of(('New', 'new'), ('x/New', 'x/new'), ('x/Sub', 'x/sub'))
	return ('create', 'new'), ('create', 'New'), ('create', 'x/')


def a_folder_goes(vault):
	# the vault holds one file for two rows
	vault.write({'d/e\u0301': 'mm'})
	vault.backup(('create', 'd/e\u0301'))
	vault.remove('d/\u00e9')
	# the newest version lacks the other now, which has a row
	vault.backup(('delete', 'd/\u00e9'))
	vault.remove('d/')
	# moved out of the monitored folder, so it goes in one event, and into the version before in one exchange
	return ('delete', 'd/'),


def the_first_of_two_with_rows_goes(vault):
	vault.write({'readmE': 'r2', 'CC/z': 'z', 'k': '3'})
	vault.backup(('create', 'readmE'), ('create', 'CC/'), ('modify', 'k'))
	vault.remove('readme')
	vault.remove('cc/')
	return ('delete', 'readme'), ('delete', 'cc/')


# {name: (the tree, what makes the batch)}
CUTS = {'renamed_in_case': ({'Photos/a': 'a', 'Photos/s/b': 'b', 'readme': 'r', 'k': 'k'}, in_case),
	'first_of_two_goes': ({'Makefile': 'M', 'k': 'k'}, first_of_two),
	# the names the other way round than the rows' order: the folder is listed as sub
	'two_folders': ({'sub/k': 'k', 'sub/d/m': 'm', 'k': 'k'}, in_two_folders),
	'first_of_two_folders_goes': ({'sub/k': 'k', 'sub/d/m': 'm', 'k': 'k'}, the_first_of_two_folders),
	'two_change_places': ({'cc/a': 'a', 'cc/b': 'b', 'k': 'k'}, two_that_change_places),
	'a_name_taken_anew': ({'cc/a': 'a', 'cc/b': 'b', 'readme': 'r', 'k': 'k'}, a_name_taken_anew),
	'in_case_beside_a_third': ({'cc/a': 'a', 'cc/b': 'b', 'k': 'k'}, in_case_beside_a_third),
	'two_new_ones': ({'k': 'k'}, two_new_ones),
	# made and cut as a release before the names were told apart, then started by this one: a row for each of the two names
	'a_folder_goes': ({'d/\u00e9': 'M', 'd/k': 'k', 'k': 'k'}, a_folder_goes),
	'first_of_two_with_rows_goes': ({'cc/a': 'a', 'cc/b': 'b', 'readme': 'r', 'k': 'k'}, the_first_of_two_with_rows_goes)}
OLDER = ('a_folder_goes', 'first_of_two_with_rows_goes')


@pytest.mark.parametrize('database', ['kept', 'lost'])
@pytest.mark.parametrize('name', CUTS)
def test_a_cut_at_any_step_of_a_batch_with_such_names_leaves_each_version_as_it_was(job, tmp_path, monkeypatch, request, mode, name, database):
	# FAILS: a version made before lacks what the batch reached under another spelling; and with that mended the start after the cut fails (cannot make the tree ... ready for its
	# roll-forward), or gives that version a name it did not have: what it holds under another spelling was removed from the tree as the batch's own; a link moved to staging was put back
	# for each of two rows, the first under its row's spelling; and a row with no file was looked for behind the link that a cut exchange leaves in the tree, which leads to itself. And a cut
	# between two renames leaves the tree listing CC where its row says cc: the held folder mixed the contents of both
	tree, change = CUTS[name]
	vault = Vault(job, monkeypatch, mode, tree, one_name=by_case_and_accents)
	# a version more, as a hand-over cut over the only one is refused once the database is lost
	vault.write({'k': '2'})
	vault.backup(('modify', 'k'))
	# asked for by these alone: where the repository lacks that release's commit, the fixture skips the test
	as_made = functools.partial(vault.older_release, request.getfixturevalue('release_0564')) if name in OLDER else contextlib.nullcontext
	with as_made():
		events = change(vault)
	out = vault.out
	# a folder's time is given back by its row: a lost database has none, and where two rows of an older release tell of one folder here, each has a time of its own
	vault.folder_times = database == 'kept' and name != 'first_of_two_with_rows_goes'
	first = {version: vault.read(version) for version in vault.versions()}
	kept = str(tmp_path / 'kept')
	subprocess.run(['cp', '-a', job.vault, kept], check=True)
	def cut(point):
		with as_made():
			return in_child(job, point, lambda: vault.attempt(*events), kind='kill_run', deadline=CHILD_ANSWER_SECONDS)
	uncut, wrong = cut(None), []
	assert uncut.committed is True, uncut.error
	for point in range(1, uncut.steps + 1):
		subprocess.run(['rm', '-rf', job.vault], check=True)
		subprocess.run(['cp', '-a', kept, job.vault], check=True)
		# put back by another hand than the client's: its folders are new ones, of which a share's client knows nothing
		vault.folding.gone = set()
		assert cut(point).killed
		if database == 'lost':
			for file in (rv.MANIFEST_FILE_NAME, rv.MANIFEST_FILE_NAME + '-journal'):
				if os.path.lexists(os.path.join(job.job_vault, file)):
					os.remove(os.path.join(job.job_vault, file))
		vault.first, vault.out, vault.cut = dict(first), {}, True
		# a start comes later than a second after a cut
		vault.folding.later()
		try:
			vault.backup(out=out)
			made = vault.versions()
			vault.backup()
			assert vault.versions() == made, 'a version more at the next start'
		except (AssertionError, OSError, rv.JobFailure) as e:
			wrong.append((point, f'{type(e).__name__}: {e}'))
	# tests/version_view_ground_truth.py holds the versions against what they were at the cut, in the middle of a record; look() holds them against what they were before the batch. What it
	# says of a list named for other sizes than its version holds stays
	view_truth.WRONG[:] = [line for line in view_truth.WRONG if ': its list should be ' in line]
	assert wrong == [], f'{len(wrong)} of {uncut.steps} cuts wrong, the first: {wrong[0]}'


def test_a_start_after_a_cut_does_not_count_a_name_left_out(job, tmp_path, monkeypatch):
	# in a job that has met a full disk. FAILS where the version before the cut one is asked whose entry stands at a name: its folder d is a link then, so the one left out was counted, and older versions can go for its size
	vault = Vault(job, monkeypatch, 'casefold', {'d/Makefile': 'M', 'k': 'k'})
	vault.write({'d/makefile': 'm' * 100000})
	vault.backup(('create', 'd/makefile'), out={'d/makefile': 'd/Makefile'}, told=['d/makefile'])
	vault.write({'k': '2'})
	kept, wanted, wants = str(tmp_path / 'kept'), [], wants_of_the_batches(job, monkeypatch)
	subprocess.run(['cp', '-a', job.vault, kept], check=True)
	for point in itertools.count(1):
		if not in_child(job, point, lambda: vault.attempt(('modify', 'k')), kind='kill_run', deadline=CHILD_ANSWER_SECONDS).killed:
			break
		vault.lines.clear()
		wants.clear()
		assert vault.attempt() is True
		if any(line.startswith('Rolling forward') for line in vault.lines):
			wanted += [size for size, _ in wants]
		subprocess.run(['rm', '-rf', job.vault], check=True)
		subprocess.run(['cp', '-a', kept, job.vault], check=True)
	view_truth.WRONG.clear()
	assert wanted and max(wanted) < 100000, wanted


@pytest.mark.parametrize('share', SHARES)
@pytest.mark.parametrize('second', ['a_folder', 'a_file', 'a_file_first'])
def test_two_new_names_with_a_third_between_them_fail_each_attempt_where_a_client_says_that_nothing_is_there(job, monkeypatch, share, second):
	# pins what stays (the second of two new names counts as free: the client saw that nothing was there, and holds the folder's listing, made for the third one, after the first was put), so that a later change
	# is seen. The first is a file, the second a folder; each attempt fails, a start's too. With two folders the first attempt alone fails: the next one, a start's, leaves one of them out, with its line
	names = {'a_folder': ('d/Sub/k', 'd/old/p', 'd/sub/l'), 'a_file': ('d/Sub', 'd/sub/l', 'd/zed/p'), 'a_file_first': ('d/sub/l', 'd/Sub', 'd/zed/p')}[second]
	vault = Vault(job, monkeypatch, share, {'d/x': 'x', 'd/Old/o': 'o', 'd/Zed/z': 'z', 'k': 'k'})
	if vault.folding.answers is None:
		pytest.skip('a real share answers as it does')
	vault.write({rel: rel for rel in names})
	events = [('create', rel) for name in names for rel in (f'{os.path.dirname(name)}/', name) if rel != 'd/']
	if second == 'a_folder':
		with pytest.raises(rv.JobFailure, match='making the folder .*/d/[sS]ub in the version failed'):
			vault.attempt(*events)
		vault.folding.later()
		vault.backup(out=one_of(('d/Sub', 'd/sub'), ('d/Old', 'd/old')))
		vault.backup()
		return
	for attempt in (lambda: vault.attempt(*events), vault.attempt, vault.attempt):
		with pytest.raises(FileExistsError, match='[sS]ub'):
			attempt()
		vault.folding.later()


@pytest.mark.parametrize('share', SHARES)
def test_a_file_moved_onto_a_name_that_the_client_holds_to_be_free_replaces_the_other_names_file(job, monkeypatch, share):
	# pins what stays, so that a later change is seen: the delete of d/BB left the client knowing of nothing there, d is listed for d/X beside d/x once d/bb came, and the move onto d/BB counts as free. The
	# client's rename replaces, so the newest version holds under the one name the other one's text, with no line; the next start puts it right. The versions before are as they were
	vault = Vault(job, monkeypatch, share, {'d/x': 'x', 'd/y': 'y', 'd/c': 'c', 'd/e': 'e', 'k': 'k'})
	if vault.folding.answers is None:
		pytest.skip('a real share answers as it does')
	for source, target in (('d/e', 'd/bb'), ('d/y', 'd/X'), ('d/c', 'd/BB')):
		vault.move(source, target)
	vault.said.clear()
	assert vault.attempt(('delete', 'd/BB'), ('move', 'd/bb', 'd/e'), ('move', 'd/X', 'd/y'), ('move', 'd/BB', 'd/c')) is True
	vault.look()
	assert vault.newest() == {'d/x': 'x', 'd/bb': 'c', 'k': 'k'} and set(vault.told()) == {'d/X'}
	vault.folding.later()
	vault.backup(out={'d/X': 'd/x', 'd/BB': 'd/bb'})
	assert vault.newest() == {'d/x': 'x', 'd/bb': 'e', 'k': 'k'}
	# (the books counted the file that was replaced, so that version's change list is named for one file more than the version holds)
	assert view_truth.WRONG and all(': its list should be ' in line for line in view_truth.WRONG), view_truth.WRONG
	view_truth.WRONG.clear()


@pytest.mark.parametrize('share', SHARES)
def test_a_share_says_that_nothing_is_where_a_queued_rm_removed_and_refuses_the_mkdir(tmp_path, monkeypatch, share):
	# pins what the stand-in takes such a client to do (read in the kernel's source; a real share's File exists, 2026-12-26, fits it): once the folder is listed nothing is there for the client, though the server
	# finds by that name what stands there in other letters, so a mkdir by it is refused, which has the client ask again
	Folding(monkeypatch, os.path.realpath(tmp_path), share)
	os.mkdir(tmp_path / 'Sub')
	removal = rv.multiCMD.AsyncExecutor(semaphore=threading.Semaphore(4), quiet=True)
	removal.run_command(['rm', '-rf', str(tmp_path / 'Sub')])
	removal.wait()
	os.mkdir(tmp_path / 'sub')
	assert os.listdir(tmp_path) == ['sub'] and not os.path.lexists(tmp_path / 'Sub')
	with pytest.raises(FileExistsError):
		os.mkdir(tmp_path / 'Sub')
	assert os.path.lexists(tmp_path / 'Sub')


# ---- a vault that takes two ways to write an accent for one, and tells the cases apart ------------------------------------------

def test_a_vault_that_folds_accents_alone_tells_the_cases_apart(job, monkeypatch):
	# FAILS where such a vault is not asked: the second way to write the accent is read under the first one's name, with no line. What differs in case alone is two entries throughout, in a folder's name too, and by the rows
	# as they are held against the version at a start
	accent, other = 'caf\u00e9', 'cafe\u0301'
	vault = Vault(job, monkeypatch, 'renames', {'README': 'R', 'readme': 'r', 'Sub/f': 'F', 'sub/f': 'f', accent: 'c', 'k': 'k'}, one_name=by_accents)
	vault.write({'README': 'R2', 'readme': 'r2'})
	vault.backup(('modify', 'README'), ('modify', 'readme'))
	vault.move('README', 'ReadMe')
	vault.backup(('move', 'ReadMe', 'README'))
	vault.write({other: 'd'})
	vault.backup(('create', other), out={other: accent}, told=[other])
	vault.move('sub', 'suB')
	vault.backup(('move', 'suB/', 'sub/'))
	vault.backup()
	manifest = rv.VaultManifest(job.job_vault)
	manifest.begin()
	manifest.conn.execute("DELETE FROM entries WHERE path = 'readme'")
	manifest.commit()
	manifest.close()
	made = vault.versions()
	vault.backup()
	assert len(vault.versions()) <= len(made) + 1 and vault.newest() == {'ReadMe': 'R2', 'readme': 'r2', 'Sub/f': 'F', 'suB/f': 'f', accent: 'c', 'k': 'k'}
	vault.remove(accent)
	vault.backup(('delete', accent), out={})
	# the commands take no name in other letters for the one asked: they read by the name typed, and the filesystem finds the accent
	reading = rv.vault_reading(job.job_vault)
	assert [rv.read_walked(job.job_vault, vault.versions()[-1], rel, reading).kind for rel in ('ReadMe', 'README', 'SUB/f', other, accent)] == ['file', 'missing', 'missing', 'file', 'file']


def test_a_vault_is_asked_about_accents_by_one_file_that_leaves_no_trace(tmp_path, monkeypatch):
	# FAILS where nothing asks (none of these calls). Three calls at the first need of an opening, none by the opening itself, where the vault tells the two ways apart, as most do, and none about a vault that takes the cases for one; what a cut left of the file goes. A vault that
	# refuses the name is taken for one that tells them apart. One that cannot be asked yet, with no staging folder or no room for the file, is asked again at the next need
	probe, calls, real = '.reverberator_caf\u00e9', [], {name: getattr(os, name) for name in ('open', 'lstat', 'unlink')}
	refused = []
	def noted(name):
		def call(path, *args, **kwargs):
			if isinstance(path, str) and unicodedata.normalize('NFC', os.path.basename(path)) == probe:
				calls.append(name)
				if name == 'open' and refused:
					raise OSError(refused[0], os.strerror(refused[0]), path)
			return real[name](path, *args, **kwargs)
		return call
	for name in real:
		monkeypatch.setattr(os, name, noted(name))
	def opened(folder):
		# as a daemon started again, which keeps no answer
		rv.ACCENT_ANSWERS.clear()
		calls.clear()
		manifest = rv.VaultManifest(str(folder))
		assert not calls
		first, second = manifest.folds, manifest.folds
		manifest.close()
		assert first == second
		assert not [name for _, _, names in os.walk(folder) for name in names if 'sqlite' not in name]
		return first, list(calls)
	plain, folding = tmp_path / 'plain', tmp_path / 'folding'
	for folder in (plain, folding):
		folder.mkdir()
		# a new job's vault has no staging yet: nothing is told, and each need asks again, as its first version does once it made staging
		assert opened(folder) == (False, ['open', 'open'])
		os.mkdir(rv.staging_path(str(folder)))
	assert opened(plain) == (False, ['open', 'lstat', 'unlink'])
	(plain / '.reverberator_staging' / probe).touch()
	assert opened(plain) == (False, ['open', 'lstat', 'unlink'])
	for error, made in ((errno.EILSEQ, ['open']), (errno.EINVAL, ['open']), (errno.ENOSPC, ['open', 'open']), (errno.EDQUOT, ['open', 'open'])):
		refused[:] = [error]
		assert opened(plain) == (False, made), error
	# any other error says nothing of the vault, and the step that asks fails, as at the question of the cases
	for error in (errno.EIO, errno.EACCES):
		refused[:] = [error]
		with pytest.raises(rv.VersionLookError, match=re.escape(os.strerror(error))):
			opened(plain)
	# the answer comes once it can be asked: the second need of one opening, after the room came
	refused[:] = [errno.ENOSPC]
	rv.ACCENT_ANSWERS.clear()
	manifest = rv.VaultManifest(str(plain))
	assert manifest.folds is False
	refused.clear()
	calls.clear()
	assert (manifest.folds, manifest.folds, calls) == (False, False, ['open', 'lstat', 'unlink'])
	manifest.close()
	for folder, mode, rule in ((folding, 'renames', by_accents), (plain, 'casefold', by_case)):
		with monkeypatch.context() as patched:
			Folding(patched, os.path.realpath(folder), mode, rule)
			folds, made = opened(folder)
		assert folds and bool(made) == (rule is by_accents)


def test_an_answer_about_accents_is_kept_for_the_daemons_life_by_the_vault_and_its_filesystem(tmp_path, monkeypatch):
	# FAILS where each opening of the database asks again, which writes to the vault's disk at every batch of every job (tests/test_long_paths.py: a pool's failed attempts write nothing)
	asked, takes, opening = [], rv.takes_accents_for_one, rv.VaultManifest._open
	monkeypatch.setattr(rv, 'takes_accents_for_one', lambda job_vault: asked.append(job_vault) or takes(job_vault))
	def opened():
		manifest = rv.VaultManifest(str(tmp_path))
		assert manifest.folds is False
		manifest.close()
	# no staging folder: nothing is told, and nothing kept
	opened(); opened()
	assert len(asked) == 2
	os.mkdir(rv.staging_path(str(tmp_path)))
	opened(); opened()
	assert len(asked) == 3
	# another filesystem at the same place, as a disk put in another's place
	def elsewhere(manifest):
		opening(manifest)
		manifest.disk += 1
	monkeypatch.setattr(rv.VaultManifest, '_open', elsewhere)
	opened()
	assert len(asked) == 4


def probe_fails(monkeypatch, error: int, times: int = 1, full = lambda: True) -> list:
	'''The accent question's file cannot be made, with this errno, the first times it is asked for, while full() says so; the list of the calls that failed. Asked as by a daemon started again, which keeps no answer.'''
	rv.ACCENT_ANSWERS.clear()
	probe, real, failed = '.reverberator_caf\u00e9', os.open, []
	def opening(path, *args, **kwargs):
		if isinstance(path, str) and unicodedata.normalize('NFC', os.path.basename(path)) == probe and len(failed) < times and full():
			failed.append(path)
			raise OSError(error, os.strerror(error), path)
		return real(path, *args, **kwargs)
	monkeypatch.setattr(os, 'open', opening)
	return failed


def test_an_accent_question_that_fails_once_writes_no_name_over_the_held_one(job, monkeypatch):
	# FAILS where an error is taken for "tells the two apart" for as long as the database is open: the second way to write the name is copied over the first one's entry, with no line. The attempt fails, and the next one leaves the second out with its line
	held, other = 'caf\u00e9', 'cafe\u0301'
	vault = Vault(job, monkeypatch, 'renames', {held: 'one', 'k': 'k'}, one_name=by_accents)
	vault.write({other: 'two'})
	with monkeypatch.context() as patched:
		probe_fails(patched, errno.EIO)
		with pytest.raises(rv.VersionLookError, match='Input/output error'):
			vault.attempt(('create', other))
	assert vault.newest() == {held: 'one', 'k': 'k'}
	vault.backup(('create', other), out={other: held}, told=[other])


def test_a_vault_with_no_room_for_the_accent_question_is_backed_up_and_pruned(job, monkeypatch):
	# a raise there would fail the first batch after a restart before its prunes, which make the room
	# a vault that tells the cases apart, as one that does not is never asked about accents
	vault = Vault(job, monkeypatch, 'renames', {'a': '1', 'k': 'k'}, one_name=lambda name: name, keep_n_versions=2)
	for text in '234':
		vault.write({'a': text})
		with monkeypatch.context() as patched:
			failed = probe_fails(patched, errno.ENOSPC, times=10)
			vault.backup(('modify', 'a'))
		assert failed
	assert len(vault.versions()) == 2


def test_a_vault_that_is_full_until_its_prunes_is_asked_about_accents_again_once_there_is_room(job, monkeypatch):
	# FAILS where the batch keeps the answer that it had before the prunes made room: the second way to write a folder's name is copied over the first one's entry, with no line
	held, other = 'caf\u00e9', 'cafe\u0301'
	vault = Vault(job, monkeypatch, 'renames', {held + '/f': 'one', 'k': 'k'}, one_name=by_accents, keep_n_versions=2)
	vault.write({'k': '2'})
	vault.backup(('modify', 'k'))
	# its prunes come before the batch in a job that has met a full disk
	wants_of_the_batches(job, monkeypatch)
	vault.write({other + '/f': 'two'})
	pruned, prune = [], rv.prune_oldest
	def pruning(*args, **kwargs):
		pruned.append(True)
		return prune(*args, **kwargs)
	monkeypatch.setattr(rv, 'prune_oldest', pruning)
	failed = probe_fails(monkeypatch, errno.ENOSPC, times=1000, full=lambda: not pruned)
	vault.backup(('create', other + '/'), ('create', other + '/f'), out={other: held}, told=[other])
	assert failed and pruned


def test_a_vault_with_no_staging_folder_is_asked_about_accents_before_a_later_version(job, monkeypatch):
	# FAILS where the question is asked with no staging folder there to ask in: no answer, so two ways to write a name are two, and the second is written over the held folder's entry, with no line
	held, other = 'caf\u00e9', 'cafe\u0301'
	vault = Vault(job, monkeypatch, 'renames', {held + '/f': 'one', 'k': 'k'}, one_name=by_accents)
	vault.write({'k': '2'})
	vault.backup(('modify', 'k'))
	# removed by hand, or left out when the vault was copied, and a daemon started again, which keeps no answer
	os.rmdir(rv.staging_path(job.job_vault))
	rv.ACCENT_ANSWERS.clear()
	vault.write({other + '/f': 'two'})
	vault.backup(('create', other + '/'), ('create', other + '/f'), out={other: held}, told=[other])
	assert vault.newest() == {held + '/f': 'one', 'k': '2'}


def test_a_file_linked_in_place_of_a_copy_goes_over_its_own_entry_listed_in_other_letters(job, monkeypatch, mode):
	# FAILS where the link is taken for another name's copy, as nothing was asked of what stood at its place: the version keeps the old contents, the row goes, and README is said to be left out beside readme
	vault = Vault(job, monkeypatch, mode, {'README': 'R', 'old': 'the new text', 'k': 'k'})
	newest = os.path.join(job.job_vault, vault.versions()[-1])
	# the vault lists the entry otherwise than it was written, as a filesystem that renames nothing by a name in other letters can keep it
	vault.folding.real['rename'](os.path.join(newest, 'README'), os.path.join(newest, 'readme'))
	vault.first.clear()
	vault.two = True
	shutil.copy2(os.path.join(job.monitor, 'old'), os.path.join(job.monitor, 'README'))
	vault.remove('old')
	vault.backup(('modify', 'README'), ('delete', 'old'))
	assert vault.said == []
	assert {rel.casefold(): text for rel, text in vault.newest().items()} == {'readme': 'the new text', 'k': 'k'}
