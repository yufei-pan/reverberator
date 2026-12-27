'''
A vault on a share of a Samba server with its default settings: it keeps a file named as Windows names a device (aux.c, CON) under that name, finds it by that name and by a short one, and lists
it under the short one (tests/folding.py has no such server, ShortNames below is one). Every version keeps what such a file held, and history and restore find it, whatever the server lists.
'''
import os
import re
import stat
import subprocess

import pytest

import reverberator as rv
from tests import test_names_in_case, version_view_ground_truth as view_truth
from tests.crash_child import CHILD_ANSWER_SECONDS, in_child
from tests.folding import SHARES, Folding
from tests.harness import write_rule
from tests.test_history import history
from tests.test_job_path_changed import told
from tests.test_names_in_case import Vault
from tests.test_restore import destination, restore, tree

pytestmark = pytest.mark.unit

# what the server takes for a device's name (its table leaves COM5 to COM9 and LPT5 to LPT9 out), and the form of its short names
RESERVED = re.compile(r'(?:AUX|CON|NUL|PRN|COM[1-4]|LPT[1-4])(?:\.|\Z)', re.IGNORECASE)
SHORT = re.compile(r'[^/]{6}~[^/](?:\.[^/]{1,3})?')
DIGITS = '0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ'


def stem_and_ending(name: str) -> tuple:
	stem, dot, ending = name.rpartition('.')
	return (stem, ending) if dot and re.fullmatch(r'[\w$~-]{1,3}', ending, re.ASCII) else (name, '')


def short_name(name: str) -> str:
	'''The name a Samba server lists name under: hash2_name_to_8_3() (source3/smbd/mangle_hash2.c, 4.22).'''
	if not RESERVED.match(name):
		return name
	stem, ending = stem_and_ending(name)
	value = 0xa6b93095
	for byte in stem.upper().encode():
		value = (value * 0x01000193 & 0xffffffff) ^ byte
	value &= 0x7fffffff
	digits = []
	for _ in range(6):
		digits.append(DIGITS[value % 36])
		value //= 36
	return name[0].upper() + ''.join(digits[5:0:-1]) + '~' + digits[0] + ('.' + ending.upper() if ending else '')


def test_the_stand_in_gives_the_names_that_a_real_share_gave():
	assert [short_name(name) for name in ('aux.c', 'AUX.C', 'CON', 'COM5', 'plain.c')] == ['AHY9U3~9.C', 'AHY9U3~9.C', 'CSHOFG~F', 'COM5', 'plain.c']


class Entry:
	'''One of os.scandir(), under the name that the server lists it by.'''
	def __init__(self, entry, folder: str, name: str, folding):
		self.entry, self.name, self.path, self.folding = entry, name, os.path.join(folder, name), folding
		self.is_dir, self.is_file, self.is_symlink = entry.is_dir, entry.is_file, entry.is_symlink

	def stat(self, follow_symlinks=True):
		return self.folding.numbered(self.path, self.entry.stat(follow_symlinks=follow_symlinks))

	def inode(self) -> int:
		return self.stat(follow_symlinks=False).st_ino


class Listing:
	def __init__(self, entries, folder: str, folding):
		self.entries, self.folder, self.folding = entries, folder, folding

	def __enter__(self):
		return self

	def __exit__(self, *error):
		self.entries.close()

	def __iter__(self):
		return self

	def __next__(self):
		entry = next(self.entries)
		return Entry(entry, self.folder, self.folding.shown(entry.name, self.folder), self.folding)

	def close(self):
		self.entries.close()


class ShortNames(Folding):
	'''
	A share of such a server. What is on its disk has the name it was made under; shorts, the server's "mangled names", says whether a device's name is listed short. An entry made through a short name whose
	stem the server listed since its start gets that stem and the short name's ending (lookup_name_from_8_3(): aux.C), else the short name itself. On its default mount ('serverino') the client gives the
	server's numbers up once it has met a folder by two names, a short one among them (cifs_iget(), and so a real share did).
	'''
	shorts = True

	def __init__(self, monkeypatch, root: str, mode: str, one_name=None):
		self.stems, self.mode = {}, mode
		super().__init__(monkeypatch, root, mode, self.by_either)
		listdir, scandir = os.listdir, os.scandir
		def names(path='.'):
			folder = os.readlink(f'/proc/self/fd/{path}') if isinstance(path, int) else os.fsdecode(path)
			return [self.shown(name, folder) for name in listdir(path)] if self.holds(folder) else listdir(path)
		monkeypatch.setattr(os, 'listdir', names)
		monkeypatch.setattr(os, 'scandir', lambda path='.': Listing(scandir(path), os.fsdecode(path), self) if not isinstance(path, int) and self.holds(os.fsdecode(path)) else scandir(path))

	def holds(self, path: str) -> bool:
		return (path + '/').startswith(self.root + '/')

	def by_either(self, name: str) -> str:
		return (short_name(name) if self.shorts else name).lower()

	def shown(self, name: str, folder: str = '') -> str:
		'''The name that the server lists name under. A client that is given it for folder has let go of what it knew by it, that nothing is there (cifs_prime_dcache(), fs/smb/client/readdir.c, read in 7.0).'''
		if not self.shorts or short_name(name) == name:
			return name
		self.stems[short_name(name)[:8]] = stem_and_ending(name)[0]
		self.gone.discard(os.path.join(os.path.normpath(folder), short_name(name)))
		return short_name(name)

	def spelled(self, path):
		found = super().spelled(path)
		if not self.shorts or not isinstance(found, str) or not self.holds(found) or '~' not in found:
			return found
		here = self.root
		for part in filter(None, found[len(self.root):].split('/')):
			if SHORT.fullmatch(part) and part[:8].upper() in self.stems and not self.there(os.path.join(here, part)):
				part = self.stems[part[:8].upper()] + part[8:]
			here = os.path.join(here, part)
		return here

	def there(self, path: str) -> bool:
		try:
			self.real['lstat'](path)
			return True
		except OSError:
			return False

	def numbered(self, path: str, st: os.stat_result) -> os.stat_result:
		if stat.S_ISDIR(st.st_mode) and SHORT.fullmatch(os.path.basename(os.path.normpath(path))):
			self.renumbers = True
		return super().numbered(path, st)

	def turned(self, shorts: bool) -> None:
		'''The server's setting changed and the share mounted anew: a client and a server that know of nothing.'''
		self.shorts = shorts
		self.stems.clear()
		self.later()
		self.gone = set()
		self.renumbers = self.mode == 'share'


class ShareVault(Vault):
	'''A Vault on such a share. What the monitored folder holds is held against the names that the share lists.'''

	def __init__(self, job, monkeypatch, mode: str, tree: dict, **options):
		monkeypatch.setattr(test_names_in_case, 'Folding', ShortNames)
		# it opens files past the stand-in
		monkeypatch.setattr(view_truth, 'committed_folders', lambda job_vault: [])
		super().__init__(job, monkeypatch, mode, tree, **options)

	def shown(self, rel: str) -> str:
		return '/'.join(map(self.folding.shown, rel.split('/')))

	def monitored(self) -> dict:
		return {self.shown(rel): entry for rel, entry in super().monitored().items()}

	def list_names_as_the_version_does(self) -> None:
		'''(a row has the name of the monitored folder, and the version lists the short one)'''

	def by_name(self, number: int, rel: str) -> 'str | None':
		'''The text of rel in a version, opened by its own name as a person does.'''
		with self.folding.afterwards():
			found = self.folding.followed(os.path.join(self.job.job_vault, self.versions()[number], rel))
			return self.entry(found)[1] if found else None


@pytest.fixture(params=SHARES)
def share(request):
	return request.param


FILES = ('src/aux.c', 'src/plain.c', 'CON/d/f', 'lib/aux/g', 'nul.txt', 'lib/lpt1.tar.gz', 'lib/prn.html')
# (CON/d/e and CON/e change in no version: a version that holds the folder itself leads on for them)
TREE = {**{rel: f'{rel} 0' for rel in FILES}, 'CON/d/e': 'e', 'CON/e': 'e', 'src/k': 'k', 'lib/k': 'k', 'k': 'k'}


def a_life(vault: Vault) -> dict:
	'''{rel: what each version holds of it}: nothing but other files in V1, each changed in V2, the first two of each folder's deleted in V3, others again in V4, all but plain.c deleted in V5.'''
	vault.write({'k': 'k1', 'src/k': 'k1', 'lib/k': 'k1'})
	vault.backup(('modify', 'k'), ('modify', 'src/k'), ('modify', 'lib/k'))
	vault.write({rel: f'{rel} two' for rel in FILES})
	vault.backup(*(('modify', rel) for rel in FILES))
	for rel in ('src/aux.c', 'CON/d/f'):
		vault.remove(rel)
	vault.backup(('delete', 'src/aux.c'), ('delete', 'CON/d/f'))
	vault.write({'k': 'k4', 'src/k': 'k4', 'lib/k': 'k4'})
	vault.backup(('modify', 'k'), ('modify', 'src/k'), ('modify', 'lib/k'))
	for rel in ('CON/', 'lib/aux/', 'nul.txt', 'lib/lpt1.tar.gz', 'lib/prn.html'):
		vault.remove(rel)
	vault.backup(('delete', 'CON/d/e'), ('delete', 'CON/d/'), ('delete', 'CON/e'), ('delete', 'CON/'), ('delete', 'lib/aux/g'), ('delete', 'lib/aux/'), ('delete', 'nul.txt'), ('delete', 'lib/lpt1.tar.gz'), ('delete', 'lib/prn.html'))
	held = {}
	for rel in FILES:
		first, second = f'{rel} 0', f'{rel} two'
		last = {'src/plain.c': (second,) * 3, 'src/aux.c': (None,) * 3, 'CON/d/f': (None,) * 3}.get(rel, (second, second, None))
		held[rel] = (first, first, second, *last)
	return held


def test_every_version_keeps_what_a_file_named_as_a_device_held(job, monkeypatch, share):
	# FAILS where the forward link found at such a file is not told to be its own: V0 and V1 read what V2 wrote, and lacked what V3 and V5 deleted (look(), in each backup())
	vault = ShareVault(job, monkeypatch, share, TREE)
	held = a_life(vault)
	assert {rel: tuple(vault.by_name(number, rel) for number in range(6)) for rel in FILES} == held
	# and a start with nothing changed makes no version
	vault.backup()
	assert len(vault.versions()) == 6


def given_back(job, tmp_path, capsys, number: int, what: str) -> dict:
	'''What a restore of what from a version leaves, which must exit 0, and for a path that the version does not hold 2: {rel: text}.'''
	out = destination(tmp_path, f'out-{len(os.listdir(tmp_path))}')
	code, _, err = restore(tmp_path, capsys, os.path.join(job.monitor, what), out, '--version', str(number))
	return {rel: text for rel, text in tree(out).items() if text is not None} if code == 0 else code


@pytest.mark.parametrize('turns', [(), (False,), (False, True)], ids=['as_it_was', 'mangled_names_off', 'and_on_again'])
def test_history_and_restore_give_such_a_file_back_whatever_the_server_lists_by_now(job, monkeypatch, tmp_path, capsys, share, turns):
	# FAILS: a restore of aux.c from a version whose link leads on left that link, which leads nowhere there, exit 0, and one of CON/d/f exit 2; once the server lists such names as they are, every
	# version made before lacked them for good, unchanged ones too
	vault = ShareVault(job, monkeypatch, share, TREE)
	held = a_life(vault)
	write_rule(job)
	# (once the setting changed a person who follows the links by hand comes to nothing in the versions made before: docs/limitations.md)
	vault.foreign = True
	for shorts in turns:
		vault.folding.turned(shorts)
		number = len(vault.versions())
		for rel, text in (('src/aux.c', 'again'), ('lib/con.d/x', 'x')):
			vault.write({rel: f'{text} {number}'})
		vault.backup(('create', 'src/aux.c') if number == 6 else ('modify', 'src/aux.c'), ('create', 'lib/con.d/') if number == 6 else ('modify', 'lib/con.d/x'))
		vault.write({'k': f'k{number}', 'src/k': f'k{number}'})
		vault.backup(('modify', 'k'), ('modify', 'src/k'))
		held = {rel: (*texts, *((f'again {number}',) * 2 if rel == 'src/aux.c' else (texts[-1],) * 2)) for rel, texts in held.items()}
	for number in range(len(vault.versions())):
		for rel, texts in held.items():
			name = os.path.basename(rel)
			assert given_back(job, tmp_path, capsys, number, rel) == ({name: texts[number]} if texts[number] is not None else 2), (number, rel)
		# a folder's restore gives the names that the version lists
		wanted = {name.lower(): texts[number] for name, texts in ((os.path.basename(rel), texts) for rel, texts in held.items() if rel.startswith('src/')) if texts[number] is not None}
		listed = {rel.partition('/')[2].lower(): text for rel, text in given_back(job, tmp_path, capsys, number, 'src').items() if not rel.endswith('/k')}
		assert listed in (wanted, {short_name(name).lower(): text for name, text in wanted.items()}), number
	# (with mangled names off the newest version that holds the old entry lists it as aux.C, by which its change list has no row: changed)
	code, out, err = history(tmp_path, capsys, os.path.join(job.monitor, 'src/aux.c'))
	changes = {2: 'changed' if turns[-1:] == (False,) else 'modified', 3: 'deleted', **{number: 'created' if number == 6 else 'modified' for number in (6, 8)[:len(turns)]}, 0: 'oldest kept copy'}
	assert code == 0 and {number: line.split('  ')[0] for number, (line, _) in told(out).items()} == changes, out


def before_the_cut(vault: Vault) -> tuple:
	vault.write({'src/aux.c': 'two', 'CON/new': 'n', 'lib/k': 'k2'})
	vault.remove('CON/d/')
	vault.remove('nul.txt')
	vault.move('lib/aux', 'lib/moved')
	return ('modify', 'src/aux.c'), ('create', 'CON/new'), ('modify', 'lib/k'), ('delete', 'CON/d/f'), ('delete', 'CON/d/e'), ('delete', 'CON/d/'), ('delete', 'nul.txt'), ('move', 'lib/moved/', 'lib/aux/')


@pytest.mark.parametrize('turned, database', [(False, 'kept'), (False, 'lost'), (True, 'kept')], ids=['as_it_was', 'its_database_lost', 'mangled_names_off_at_the_cut'])
def test_a_cut_at_any_step_leaves_each_version_as_it_was(job, tmp_path, monkeypatch, share, turned, database):
	# FAILS as the test of a life does, and with mangled names turned off beside the cut where the scan does not tell such a link to be the version's own
	vault = ShareVault(job, monkeypatch, share, {rel: text for rel, text in TREE.items() if rel not in ('lib/lpt1.tar.gz', 'lib/prn.html')})
	vault.write({'k': '2'})
	vault.backup(('modify', 'k'))
	held = {rel: text for rel, text in vault.monitored().items() if text[0] == 'file'}
	names = {vault.shown(rel): rel for rel in TREE}
	events = before_the_cut(vault)
	kept, wrong = str(tmp_path / 'kept'), []
	subprocess.run(['cp', '-a', job.vault, kept], check=True)
	def cut(point):
		return in_child(job, point, lambda: vault.attempt(*events), kind='kill_run', deadline=CHILD_ANSWER_SECONDS)
	uncut = cut(None)
	assert uncut.committed is True, uncut.error
	write_rule(job)
	for point in range(1, uncut.steps + 1):
		subprocess.run(['rm', '-rf', job.vault], check=True)
		subprocess.run(['cp', '-a', kept, job.vault], check=True)
		vault.folding.turned(True)
		assert cut(point).killed
		if database == 'lost':
			for file in (rv.MANIFEST_FILE_NAME, rv.MANIFEST_FILE_NAME + '-journal'):
				if os.path.lexists(os.path.join(job.job_vault, file)):
					os.remove(os.path.join(job.job_vault, file))
		vault.folding.turned(not turned)
		try:
			assert vault.attempt() is True
			made = vault.versions()
			# (a start comes later than a second after a change)
			vault.folding.later()
			assert vault.attempt() is True
			assert vault.versions() == made, 'a version more at the next start'
			# V0 and V1, each file by its own name as the commands read it
			with vault.folding.afterwards():
				for number in (0, 1):
					for short, entry in held.items():
						walked = rv.walk_version(job.job_vault, number, names[short], {})
						text = vault.entry(walked.path)[1] if walked.kind == 'file' else walked.kind
						assert text == (entry[1] if (number, names[short]) != (0, 'k') else 'k'), (number, names[short])
			newest = {rel.lower(): text for rel, text in vault.newest().items()}
			assert newest == {rel.lower(): entry[1] for rel, entry in vault.monitored().items() if entry[0] == 'file'}, 'the newest'
		except (AssertionError, OSError, rv.JobFailure) as e:
			wrong.append((point, f'{type(e).__name__}: {e}'))
	view_truth.WRONG.clear()
	assert wrong == [], f'{len(wrong)} of {uncut.steps} cuts wrong, the first: {wrong[0]}'


def test_a_link_of_the_monitored_folder_stays_its_own(job, monkeypatch, share):
	# of a form near a forward link's: another file's, another ending, a folder more
	links = {f'src/{name}': (text,) for name, text in (('aux.h', '../../V1--x/src/con.h'), ('nul', '../AHY9U3~9'), ('con.c', 'AHY9U3~9.C'))}
	vault = ShareVault(job, monkeypatch, share, {**links, 'src/k': 'k'})
	vault.write({'src/k': '2'})
	vault.backup(('modify', 'src/k'))
	for rel in links:
		vault.remove(rel)
	vault.backup(*(('delete', rel) for rel in links))


def test_an_ordinary_vault_is_asked_nothing_more(job, monkeypatch):
	# a name with ~ in it, as editors leave them, and a device's, on a filesystem that lists each as it is
	assert rv.by_names_of('../../V2--x/src/notes~', 'src/notes~') == '../../V2--x/src/notes~'
	assert rv.by_names_of('../V2--x/aux.c', 'aux.c') == '../V2--x/aux.c'
	assert rv.by_names_of('PROGRA~1', 'aux.c') == 'PROGRA~1'


@pytest.mark.parametrize('one, other', [
	# no device's name: two names in other letters, two short ones
	('Report~1.doc', 'report~1.doc'), ('backup~1.txt', 'backup~2.txt'), ('aux.txt', 'AUX.TXT'),
	# two devices' names
	('aux.h', 'aux.c'), ('con', 'com1'),
	# a device's and a short name of another letter, or of another ending
	('aux.c', 'BHY9U3~9.C'), ('aux.c', 'AHY9U3~9.H'), ('con', 'CSHOFG~F.C'), ('prn.html', 'PVF8EX~S.HTM'),
])
def test_two_names_stay_two_whatever_form_they_have(one, other):
	# FAILS where each name of either form is cut to its first letter: a file's link was another's, and history and restore said nothing of the name that a version holds. In old~, as a path with ~ is looked at
	for rel, there in ((one, other), (other, one)):
		text = f'../../V2--x/old~/{there}'
		assert rv.by_names_of(text, f'old~/{rel}') == text, rel


def test_a_link_of_the_monitored_folder_that_shares_a_first_letter_is_restored_as_a_link(job, monkeypatch, share):
	# FAILS as the test above does: each was taken for the version's own link, which leads nowhere. (The names of a version, as the commands ask for them)
	version = '../../V2--2021-01-01_00-00-00_-0800/old~'
	# (another ending each time: a short name of the link's own letter and ending would be of the vault's form)
	links = {'old~/con.h': f'{version}/com1.c', 'old~/aux.c': f'{version}/Archiv~1.h', 'old~/nul.txt': f'{version}/NUL.doc', 'old~/Report~1.doc': f'{version}/report~1.doc'}
	vault = ShareVault(job, monkeypatch, share, {'k': 'k'})
	# the test's own reading of a version follows any link whose text names a version, as it knows of none of the monitored folder's: the commands alone are asked
	vault.foreign = vault.two = True
	vault.write({rel: (text,) for rel, text in links.items()})
	vault.backup(('create', 'old~/'))
	with vault.folding.afterwards():
		assert {rel: rv.walk_version(job.job_vault, 1, rel, {}).kind for rel in links} == {rel: 'symlink' for rel in links}


def test_such_names_beside_each_other_and_renamed(job, monkeypatch, share):
	# their short names begin alike and end alike: each link is its own name's
	vault = ShareVault(job, monkeypatch, share, {**{f'd/{name}': name for name in ('con.c', 'com1.c', 'com2.c', 'COM5.c', 'aux.c', 'aux.h', 'k')}, 'NUL/lpt1/prn': 'p', 'NUL/lpt2/prn': 'q', 'k': 'k'})
	vault.write({'k': '2', 'd/k': '2'})
	vault.backup(('modify', 'k'), ('modify', 'd/k'))
	vault.write({'d/com1.c': 'com1 2', 'NUL/lpt2/prn': 'q2'})
	vault.remove('d/con.c')
	vault.backup(('modify', 'd/com1.c'), ('delete', 'd/con.c'), ('modify', 'NUL/lpt2/prn'))
	vault.move('d/aux.c', 'd/t')
	vault.move('d/aux.h', 'd/aux.c')
	vault.move('d/t', 'd/aux.h')
	vault.move('NUL/lpt1', 'NUL/lpt3')
	vault.backup(('move', 'd/t', 'd/aux.c'), ('move', 'd/aux.c', 'd/aux.h'), ('move', 'd/aux.h', 'd/t'), ('move', 'NUL/lpt3/', 'NUL/lpt1/'))
	vault.move('d/com2.c', 'd/COM2.C')
	vault.move('d', 'D')
	vault.write({'D/aux.c': 'aux 5'})
	vault.backup(('move', 'd/COM2.C', 'd/com2.c'), ('move', 'D/', 'd/'), ('modify', 'D/aux.c'))
	vault.remove('NUL/')
	vault.remove('D/')
	vault.backup(('delete', 'NUL/'), ('delete', 'D/'))
	assert vault.newest() == {'k': '2'} and len(vault.versions()) == 6
