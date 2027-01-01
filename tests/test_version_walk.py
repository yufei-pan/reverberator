'''
Round 20: the one walk through a version (spec section 4.1, plan S8). Each path part is looked at with lstat and nothing is
left to the kernel: a forward link of exactly the right text walks the same path again from the next version's root, and any
other link is a user's. Most vaults here are hand-written (tests/vaults.py), for the edge cases no batch makes; the tests of round 0.56
at the end (the commands' one read of the layout) also make real ones, with run_backup(). tests/test_history_recheck.py
reads under a running batch.
'''
import errno
import fcntl
import os
import shutil
import sqlite3
import subprocess
import sys
import threading
from collections import OrderedDict

import pytest

import reverberator as rv
from tests.crash_batches import build_base
from tests.harness import create_job, event_entry, run_backup, seed_monitor, write_rule
from tests.test_r_scan import failing_at, hand_made_054, not_on_r, untouched
from tests.vault_oracle import forward_text, landing, version_number
from tests.vaults import FORWARD, Link, forward_chain, put_list, record_layout, version_name, write_version

pytestmark = pytest.mark.unit


@pytest.fixture
def vault(tmp_path):
	path = str(tmp_path / 'job')
	os.mkdir(path)
	return path


def at(vault, number, rel=''):
	return os.path.join(vault, version_name(number), rel) if rel else os.path.join(vault, version_name(number))


def test_each_component_is_lstated_and_nothing_followed_by_the_kernel(vault, monkeypatch):
	write_version(vault, 1, {'a/': None, 'a/b': FORWARD})
	write_version(vault, 2, {'a': FORWARD})
	write_version(vault, 3, {'a/b/c': 'held'})
	seen = []
	real_lstat = os.lstat
	def lstat(path, *args, **kwargs):
		seen.append(path)
		return real_lstat(path, *args, **kwargs)
	def never(path, *args, **kwargs):
		raise AssertionError(f'the kernel was asked to follow {path}')
	with monkeypatch.context() as patched:
		patched.setattr(os, 'lstat', lstat)
		patched.setattr(os, 'stat', never)
		patched.setattr(os.path, 'realpath', never)
		walked = rv.walk_version(vault, 1, 'a/b/c')
	assert seen == [at(vault, 1), at(vault, 1, 'a'), at(vault, 1, 'a/b'), at(vault, 2), at(vault, 2, 'a'),
		at(vault, 3), at(vault, 3, 'a'), at(vault, 3, 'a/b'), at(vault, 3, 'a/b/c')]
	# nothing above an entry looked at was a link: the kernel had none to follow
	for path in seen:
		assert not os.path.islink(os.path.dirname(path))
	assert (walked.kind, walked.path) == ('file', at(vault, 3, 'a/b/c'))
	assert walked.st.st_ino == os.lstat(at(vault, 3, 'a/b/c')).st_ino


@pytest.mark.parametrize('hops', [1, 2, 5, 41, 60])
def test_a_forward_link_lands_in_the_version_after(vault, hops):
	forward_chain(vault, 1, 1 + hops, {'d/e/f': 'held'})
	walked = rv.walk_version(vault, 1, 'd/e/f')
	assert (walked.kind, walked.path) == ('file', at(vault, 1 + hops, 'd/e/f'))
	assert walked.followed == [(at(vault, number, 'd'), forward_text('d', version_name(number + 1))) for number in range(1, 1 + hops)]
	folder = rv.walk_version(vault, 1, 'd/e')
	assert (folder.kind, folder.path) == ('folder', at(vault, 1 + hops, 'd/e'))


def test_a_forward_link_is_judged_at_every_depth(vault):
	write_version(vault, 1, {'a/b/c/': None, 'a/b/c/f': FORWARD})
	write_version(vault, 2, {'a/b/': None, 'a/b/c': FORWARD})
	write_version(vault, 3, {'a': FORWARD})
	write_version(vault, 4, {'a/b/c/f': 'held'})
	assert rv.walk_version(vault, 1, 'a/b/c/f').path == at(vault, 4, 'a/b/c/f')
	assert [path for path, _ in rv.walk_version(vault, 1, 'a/b/c/f').followed] == [at(vault, 1, 'a/b/c/f'), at(vault, 2, 'a/b/c'), at(vault, 3, 'a')]


def test_the_tree_of_a_cut_batch_is_walked_with_no_change_list(vault):
	# the next version comes from the link's text alone: a folder with no list is walked as any other
	write_version(vault, 1, {'a': FORWARD})
	write_version(vault, 2, {'a': 'in the tree'})
	assert not [name for name in os.listdir(vault) if name.endswith(rv.CONTENT_FILE_EXTENSION_NAME)]
	assert rv.walk_version(vault, 1, 'a').path == at(vault, 2, 'a')


def test_a_special_file_and_the_root_read_as_ever(vault):
	top = write_version(vault, 1, {'a/': None})
	os.mkfifo(os.path.join(top, 'pipe'))
	assert rv.walk_version(vault, 1, 'pipe').kind == 'file'
	root = rv.walk_version(vault, 1, '')
	assert (root.kind, root.path, root.followed) == ('folder', top, [])


@pytest.mark.parametrize('text', [
	'../V2--2030-01-01_00-00-00_+0000/other',
	'a',
	'../../V2--2030-01-01_00-00-00_+0000/l',
	'../V2--2030-01-01_00-00-00_+0000/./l',
	'../V2--2030-01-01_00-00-00_+0000/l/',
	'../V2--2030-01-01_00-00-00_+0000//l',
	'../V2--notatime/l',
	'../V02--2030-01-01_00-00-00_+0000/l',
])
def test_a_users_link_is_never_followed(vault, text):
	write_version(vault, 1, {'l': Link(text)})
	write_version(vault, 2, {'l': 'held', 'other': 'held', 'a': 'held'})
	walked = rv.walk_version(vault, 1, 'l')
	assert (walked.kind, walked.path, walked.followed) == ('symlink', at(vault, 1, 'l'), [])
	assert walked.detail == text


@pytest.mark.parametrize('text', ['../V2--2030-01-01_00-00-00_+0000/l', './../V2--2030-01-01_00-00-00_+0000/l', '../../V7--2030-01-01_00-00-00_+0000/x'])
def test_a_link_with_a_dot_before_the_form_of_the_vaults_own_is_a_users_and_reads_without_it(vault, text):
	write_version(vault, 1, {'l': Link('./' + text)})
	write_version(vault, 2, {'l': 'held'})
	walked = rv.walk_version(vault, 1, 'l')
	assert (walked.kind, walked.path, walked.followed, walked.detail) == ('symlink', at(vault, 1, 'l'), [], text)


def test_a_users_link_naming_a_later_versions_real_path_is_a_users_link(vault):
	# the absolute form of the very entry, and a relative one into a version further on
	write_version(vault, 1, {'abs': Link(at(vault, 2, 'abs')), 'far': Link(forward_text('far', version_name(3)))})
	write_version(vault, 2, {'abs': 'held', 'far': FORWARD})
	write_version(vault, 3, {'far': 'held'})
	assert rv.walk_version(vault, 1, 'abs')[:2] == ('symlink', at(vault, 1, 'abs'))
	assert rv.walk_version(vault, 1, 'far')[:2] == ('symlink', at(vault, 1, 'far'))


@pytest.mark.parametrize('number', [0, 1, 2, 4, 12])
def test_a_forward_text_for_another_number_is_a_users_link(vault, number):
	write_version(vault, 1, {'held': 'x'})
	write_version(vault, 3, {'held': 'x'})
	write_version(vault, 4, {'held': 'x'})
	write_version(vault, 2, {'l': Link(forward_text('l', version_name(number)))})
	walked = rv.walk_version(vault, 2, 'l')
	assert (walked.kind, walked.path, walked.followed) == ('symlink', at(vault, 2, 'l'), [])


def test_a_link_above_the_last_component_is_a_missing_path(vault):
	write_version(vault, 1, {'real/': None, 'real/x': 'x', 'rel': Link('real'), 'out': Link('/usr'), 'up': Link('../V2--2030-01-01_00-00-00_+0000/real'), 'f': 'file'})
	write_version(vault, 2, {'real/x': 'x'})
	for rel, part in (('rel/x', 'rel'), ('out/bin', 'out'), ('up/x', 'up')):
		walked = rv.walk_version(vault, 1, rel)
		assert walked.kind == 'missing', rel
		assert walked.path == at(vault, 1, rel)
		assert f'{part} is a symlink' in walked.detail
	assert rv.walk_version(vault, 1, 'f/x').kind == 'missing'
	# a forward link to a file above the last component too
	write_version(vault, 3, {'g': FORWARD})
	write_version(vault, 4, {'g': 'a file'})
	assert rv.walk_version(vault, 3, 'g/x').kind == 'missing'


def test_a_version_removed_by_hand_reads_as_missing_not_an_error(vault):
	forward_chain(vault, 1, 3, {'a/x': 'held'})
	os.rename(at(vault, 2), at(vault, 2) + '.gone')
	walked = rv.walk_version(vault, 1, 'a/x')
	assert walked.kind == 'missing' and walked.followed == [(at(vault, 1, 'a'), forward_text('a', version_name(2)))]
	assert rv.resolve_version_entry(vault, at(vault, 1), 'a/x', '/monitored').kind == 'missing'
	# the version asked for itself
	assert rv.walk_version(vault, 2, 'a/x').kind == 'missing'
	assert rv.walk_version(vault, 9, 'a/x').kind == 'missing'
	assert rv.walk_version(os.path.join(vault, 'no vault'), 1, 'a/x').kind == 'missing'


def test_an_entry_gone_from_the_tree_reads_as_missing(vault):
	forward_chain(vault, 1, 3, {'a/x': 'held'})
	os.remove(at(vault, 3, 'a/x'))
	assert rv.walk_version(vault, 1, 'a/x').kind == 'missing'


def test_a_folder_that_cannot_be_looked_at_is_unreadable(vault, monkeypatch):
	forward_chain(vault, 1, 3, {'a/x': 'held'})
	real_lstat = os.lstat
	def lstat(path, *args, **kwargs):
		if path == at(vault, 2, 'a'):
			raise OSError(errno.EIO, 'Input/output error')
		return real_lstat(path, *args, **kwargs)
	monkeypatch.setattr(os, 'lstat', lstat)
	walked = rv.walk_version(vault, 1, 'a/x')
	assert walked.kind == 'unreadable' and 'Input/output error' in walked.detail


@pytest.mark.parametrize('error', [errno.ENOENT, errno.ENAMETOOLONG])
def test_a_name_that_a_pool_does_not_give_is_asked_of_its_disks_before_it_is_missing(vault, monkeypatch, error):
	# FAILS with ENAMETOOLONG up to 0.56.11: an entry of an older release that lies on a disk whose own path is longer than the pool's, past the limit there alone, read as missing with no word
	write_version(vault, 1, {'d/': None, 'd/f': 'f'})
	path, asked = at(vault, 1, 'd/f'), []
	failing_at(monkeypatch, 'lstat', path, error)
	def tell(folder, name):
		asked.append((folder, name))
		return answers
	answers = [('/mnt/a', OSError(errno.ENAMETOOLONG, 'File name too long', '/mnt/a/longer/d/f'))]
	assert rv.walk_version(vault, 1, 'd/f', tell=tell)._replace(st=None) == rv.Walked('unreadable', path, None, [], str(answers[0][1]))
	assert asked == [(os.path.dirname(path), 'f')]
	answers = []
	assert rv.walk_version(vault, 1, 'd/f', tell=tell).kind == rv.walk_version(vault, 1, 'd/f').kind == 'missing'


def test_a_link_turned_real_as_it_is_read_is_walked_again(vault, monkeypatch):
	# a record: lstat saw the forward link, and readlink finds the folder it became
	forward_chain(vault, 1, 2, {'a/x': 'held'})
	real_readlink = os.readlink
	def readlink(path, *args, **kwargs):
		if path == at(vault, 1, 'a') and os.path.islink(path):
			os.remove(path)
			os.mkdir(path)
			with open(os.path.join(path, 'x'), 'w') as f:
				f.write('recorded')
		return real_readlink(path, *args, **kwargs)
	monkeypatch.setattr(os, 'readlink', readlink)
	walked = rv.walk_version(vault, 1, 'a/x')
	assert (walked.kind, walked.path, walked.followed) == ('file', at(vault, 1, 'a/x'), [])


def chain_vault(vault):
	'''A vault of 0.54: V1 holds the copies, V2 and V3 link back to them; a moved file's link names its old path.'''
	write_version(vault, 1, {'a/x': 'held', 'a/old': 'moved', 'folder/inside': 'in'})
	write_version(vault, 2, {'a/': None, 'a/x': Link(f'../../{version_name(1)}/a/x'), 'a/new': Link(f'../../{version_name(1)}/a/old')})
	write_version(vault, 3, {'a/': None, 'a/x': Link(f'../../{version_name(2)}/a/x'), 'b/': None, 'b/deep': Link(f'../{version_name(2)}/a/new')})
	for number in (1, 2, 3):
		put_list(vault, number, b'path')


def test_a_chain_form_link_to_a_folder_or_through_a_link_is_a_users_link(vault):
	# the daemon links files only, and its copies sit under real folders
	write_version(vault, 1, {'folder/inside': 'in', 'real/x': 'x', 'via': Link('real')})
	write_version(vault, 2, {'l': Link(f'../{version_name(1)}/folder'), 'm': Link(f'../{version_name(1)}/via/x')})
	for rel in 'lm':
		walked = rv.walk_version(vault, 2, rel)
		assert (walked.kind, walked.path, walked.followed) == ('symlink', at(vault, 2, rel), [])


def test_a_users_link_of_chain_form_above_the_last_component_is_a_missing_path(vault):
	write_version(vault, 1, {'folder/inside': 'in'})
	write_version(vault, 2, {'l': Link(f'../{version_name(1)}/folder')})
	assert rv.walk_version(vault, 2, 'l/inside').kind == 'missing'


def test_any_chain_form_text_leading_nowhere_is_a_users_link(vault):
	# what 0.55.9's conversion made of it too: a dangling chain became the link itself. Refusing its restore would lose it. Since round 0.56
	# a chain-form text is a user's link whatever it names (another path: a/x; the same rel in the version before: a/y and a/z), its 'dangling'
	# kind having gone with the backward walk
	write_version(vault, 1, {'other': 'x'})
	write_version(vault, 2, {'a/x': Link(f'../../{version_name(1)}/b/y'), 'a/y': Link(f'../{version_name(1)}/a/y'), 'a/z': Link(f'../../{version_name(1)}/a/z')})
	for rel in ('a/x', 'a/y', 'a/z'):
		walked = rv.walk_version(vault, 2, rel)
		assert (walked.kind, walked.path, walked.followed) == ('symlink', at(vault, 2, rel), [])


def test_a_forward_link_to_a_users_link_naming_its_own_version_ends_the_walk_there(vault):
	# a user's link of chain form that names V1 (the version whose forward link leads to it): the walk of either ends at it
	write_version(vault, 1, {'a': FORWARD})
	write_version(vault, 2, {'a': Link(f'../{version_name(1)}/a')})
	assert rv.walk_version(vault, 1, 'a')[:2] == ('symlink', at(vault, 2, 'a'))
	assert rv.walk_version(vault, 2, 'a')[:2] == ('symlink', at(vault, 2, 'a'))


def test_a_lost_manifest_reads_forward_links(vault):
	forward_chain(vault, 1, 3, {'a/x': 'held'})
	# no manifest at all, and one that is no database: forward links are read on any layout
	assert rv.read_command_layout(vault)[0] is None
	assert rv.resolve_version_entry(vault, at(vault, 1), 'a/x', '/monitored')[:2] == ('file', at(vault, 3, 'a/x'))
	with open(os.path.join(vault, rv.MANIFEST_FILE_NAME), 'w') as f:
		f.write('not a database, and long enough to be read as one' * 40)
	assert rv.read_command_layout(vault)[0] is None
	assert rv.resolve_version_entry(vault, at(vault, 1), 'a/x', '/monitored')[:2] == ('file', at(vault, 3, 'a/x'))


def test_the_layout_is_read_once_a_pass(vault):
	forward_chain(vault, 1, 3, {'a/x': 'held'})
	record_layout(vault, 'r')
	assert rv.read_command_layout(vault)[0] == 'r'
	path = os.path.join(vault, rv.MANIFEST_FILE_NAME)
	# vault_reading() raises CommandError for a vault this release does not read, and holds only the job and the state folder: the judgement
	# is layout_refusal()'s, asked here as the call asks it
	reading = rv.vault_reading(vault)
	assert rv.layout_refusal(vault, *rv.read_command_layout(vault), command=True)[0] is None
	os.remove(path)
	assert rv.read_walked(vault, version_name(1), 'a/x', reading).kind == 'file'
	# a vault that lost its database (and has no staging folder) reads as design R by its forward links since round 0.56
	rv.vault_reading(vault)
	assert rv.layout_refusal(vault, *rv.read_command_layout(vault), command=True)[0] is None


def test_resolve_keeps_its_kinds_on_design_r(vault):
	write_version(vault, 1, {'f': FORWARD, 'd': FORWARD, 'u': FORWARD, 'r': FORWARD, 'gone': FORWARD})
	write_version(vault, 2, {'f': 'held', 'd/x': 'held', 'u': Link('elsewhere'), 'r': Link('/monitored/r')})
	record_layout(vault, 'r')
	top = at(vault, 1)
	assert rv.resolve_version_entry(vault, top, 'f', '/monitored') == ('file', at(vault, 2, 'f'), '')
	assert rv.resolve_version_entry(vault, top, 'd', '/monitored') == ('folder', at(vault, 2, 'd'), '')
	assert rv.resolve_version_entry(vault, top, 'd/x', '/monitored') == ('file', at(vault, 2, 'd/x'), '')
	assert rv.resolve_version_entry(vault, top, 'u', '/monitored') == ('symlink', at(vault, 2, 'u'), 'elsewhere')
	assert rv.resolve_version_entry(vault, top, 'r', '/monitored') == ('referenced', at(vault, 2, 'r'), '/monitored/r')
	assert rv.resolve_version_entry(vault, top, 'gone', '/monitored').kind == 'missing'
	assert rv.resolve_version_entry(vault, top, 'nothing', '/monitored').kind == 'missing'
	assert rv.resolve_version_entry(vault, top, 'u/x', '/monitored').kind == 'missing'
	assert rv.resolve_version_entry(vault, top, '', '/monitored') == ('folder', top, '')


def lock_backup(job_name='j', state_dir=None, kinds=('backup', 'writing')):
	'''
	The backup lock of job_name and, from round 0.56.2 (spec section 11), its writing lock, held as a batch that writes holds them, by open
	files: the descriptors, whose close ends the batch (close_all()), as backup_is_running() asks the writing lock. kinds: the locks held, one
	of them alone to tell which one is asked.
	'''
	fds = []
	for kind in kinds:
		path = rv.job_lock_path(job_name, kind, state_dir)
		os.makedirs(os.path.dirname(path), exist_ok=True)
		fd = rv.open_job_lock(path)
		fds.append(fd)
		fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
	return fds


def close_all(fds):
	'''Each descriptor of fds closed: the batch lock_backup() stands for ends.'''
	for fd in fds:
		os.close(fd)


def test_backup_is_running_asks_the_lock_and_lets_it_go():
	# from round 0.56.2 (spec 11) the lock asked is the writing lock: no file of it where none ran, and no hold of it left behind. Each lock
	# held alone tells which one is asked, as lock_backup() holds both (Task 8's leftovers, W3): the backup lock alone (a batch that only
	# waits for a restore holds it) is no batch writing, False; the writing lock alone is one, True
	assert rv.backup_is_running(None) is False
	assert rv.backup_is_running('never ran') is False
	assert not os.path.lexists(rv.job_lock_path('never ran', 'writing'))
	fds = lock_backup()
	assert rv.backup_is_running('j') is True
	close_all(fds)
	assert rv.backup_is_running('j') is False
	for kind, writes in (('backup', False), ('writing', True)):
		fds = lock_backup(kinds=(kind,))
		try:
			assert rv.backup_is_running('j') is writes, kind
		finally:
			close_all(fds)
	assert rv.backup_is_running('j') is False
	# no hold is left behind: a batch takes it at once
	fd = rv.open_job_lock(rv.job_lock_path('j', 'writing'))
	fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
	os.close(fd)


def text_of(walked):
	if walked.kind != 'file':
		return walked.kind
	with open(walked.path) as f:
		return f.read()


def read_text(vault, number, rel, reading):
	return text_of(rv.read_walked(vault, version_name(number), rel, reading))


def test_read_walked_reads_the_landing(vault):
	forward_chain(vault, 1, 3, {'a/x': 'held'})
	assert read_text(vault, 1, 'a/x', rv.VaultReading(None, None)) == 'held'
	assert read_text(vault, 1, 'nothing', rv.VaultReading(None, None)) == 'missing'


def test_the_layout_a_pass_reads_is_the_vaults(vault):
	# a vault of 0.54 (no database, no staging folder, lists that name no path) is refused since round 0.56; recorded as R, its chain-form links are a user's
	chain_vault(vault)
	with pytest.raises(rv.CommandError) as refused:
		rv.vault_reading(vault)
	assert 'not on design R' in refused.value.message
	record_layout(vault, 'r')
	assert read_text(vault, 3, 'a/x', rv.vault_reading(vault)) == 'symlink'


def test_read_walked_walks_again_when_a_followed_link_changed(vault, monkeypatch):
	# the batch records under the reader: V1's entry becomes real, and the tree's takes the new content
	forward_chain(vault, 1, 2, {'a': 'old'})
	real = rv.walk_folder
	walks = []
	def walking(*args, **kwargs):
		walked = real(*args, **kwargs)
		walks.append(text_of(walked))
		if len(walks) == 1:
			os.remove(at(vault, 1, 'a'))
			with open(at(vault, 1, 'a'), 'w') as f:
				f.write('old, recorded')
			with open(at(vault, 2, 'a'), 'w') as f:
				f.write('new')
		return walked
	monkeypatch.setattr(rv, 'walk_folder', walking)
	assert text_of(rv.read_walked(vault, version_name(1), 'a', rv.VaultReading(None, None))) == 'old, recorded'
	assert walks == ['old', 'old, recorded']


def test_a_missing_entry_waits_for_a_running_backup(vault, capsys):
	# a pool's hand-over: the version's folder is away for a moment, and the batch holds the lock
	write_version(vault, 1, {'a': 'held'})
	os.rename(at(vault, 1), at(vault, 1) + '.away')
	fds = lock_backup()
	got = []
	reader = threading.Thread(target=lambda: got.append(text_of(rv.read_walked(vault, version_name(1), 'a', rv.VaultReading('j', None)))))
	reader.start()
	reader.join(0.3)
	assert reader.is_alive() and not got
	os.rename(at(vault, 1) + '.away', at(vault, 1))
	close_all(fds)
	reader.join(30)
	assert got == ['held']
	assert capsys.readouterr().err.count('Waiting for reverberator to finish a backup of j') == 1


def test_a_batch_ending_between_the_check_and_the_wait_gives_the_second_walk(vault, monkeypatch):
	# backup_is_running() said yes, and the batch ended before the wait looked: the wait finds none, and the answer is still the walk after it
	write_version(vault, 1, {'a': 'held'})
	os.rename(at(vault, 1), at(vault, 1) + '.away')
	monkeypatch.setattr(rv, 'backup_is_running', lambda job, state_dir=None: True)
	waits = []
	def ended(job, state_dir=None):
		waits.append(job)
		os.rename(at(vault, 1) + '.away', at(vault, 1))
		return False
	monkeypatch.setattr(rv, 'wait_for_backup', ended)
	assert text_of(rv.read_walked(vault, version_name(1), 'a', rv.VaultReading('j', None))) == 'held'
	assert waits == ['j']


def test_a_missing_entry_with_no_backup_running_is_missing_at_once(vault):
	write_version(vault, 1, {'a': 'held'})
	assert rv.read_walked(vault, version_name(1), 'nothing', rv.VaultReading('j', None)).kind == 'missing'


def test_a_link_leading_nowhere_waits_too(vault):
	forward_chain(vault, 1, 2, {'a': 'held'})
	os.rename(at(vault, 2), at(vault, 2) + '.away')
	fds = lock_backup()
	got = []
	reader = threading.Thread(target=lambda: got.append(text_of(rv.read_walked(vault, version_name(1), 'a', rv.VaultReading('j', None)))))
	reader.start()
	reader.join(0.3)
	assert reader.is_alive()
	os.rename(at(vault, 2) + '.away', at(vault, 2))
	close_all(fds)
	reader.join(30)
	assert got == ['held']


def test_the_lock_is_asked_in_the_state_folder_a_command_is_told(vault, tmp_path):
	# it pins the folder only: lock_backup() holds the backup and writing locks both, so its True holds whichever one is asked
	# (test_backup_is_running_asks_the_lock_and_lets_it_go tells them apart)
	state = str(tmp_path / 'told')
	os.mkdir(state)
	fds = lock_backup(state_dir=state)
	assert rv.backup_is_running('j', state) is True
	assert rv.backup_is_running('j') is False
	close_all(fds)
	assert rv.backup_is_running('j', state) is False


def test_a_stop_ends_the_wait_for_a_backup(vault):
	fds = lock_backup()
	rv.RESTORE_STOP.set()
	try:
		with pytest.raises(KeyboardInterrupt):
			text_of(rv.read_walked(vault, version_name(1), 'a', rv.VaultReading('j', None)))
	finally:
		rv.RESTORE_STOP.clear()
		close_all(fds)


def test_a_users_link_recorded_between_the_lstat_and_the_readlink_comes_with_its_own_lstat(vault, monkeypatch):
	# the forward link read by the lstat, the user's link a record renamed over it by the readlink: its lstat would be the forward link's
	top = write_version(vault, 1, {'u': FORWARD})
	held = write_version(vault, 2, {'u': Link('elsewhere')})
	real = os.readlink
	def readlink(path, *args, **kwargs):
		if path == os.path.join(top, 'u') and os.path.lexists(os.path.join(held, 'u')):
			os.rename(os.path.join(held, 'u'), path)
		return real(path, *args, **kwargs)
	monkeypatch.setattr(os, 'readlink', readlink)
	walked = rv.walk_version(vault, 1, 'u')
	assert (walked.kind, walked.path, walked.detail) == ('symlink', at(vault, 1, 'u'), 'elsewhere')
	assert rv.same_inode(walked.st, os.lstat(at(vault, 1, 'u')))


def test_a_real_batch_vault_walks_as_the_oracle_reads(tmp_path):
	# a vault of real batches: every version's every entry lands where the oracle's own rule lands
	job = create_job(str(tmp_path))
	build_base(job)
	folders = {version_number(name): name for name in os.listdir(job.job_vault) if version_number(name) is not None}
	assert len(folders) == 3
	checked = 0
	for number, name in folders.items():
		pending = list(os.listdir(os.path.join(job.job_vault, name)))
		while pending:
			rel = pending.pop()
			place = landing(job.job_vault, name, rel)
			walked = rv.walk_version(job.job_vault, number, rel)
			assert walked.path == os.path.join(job.job_vault, *place), rel
			checked += 1
			if walked.kind == 'folder':
				pending.extend(f'{rel}/{entry}' for entry in os.listdir(walked.path))
	assert checked > 100


# ---- round 0.56 (spec sections 1.1 and 19): the commands read the layout once, refuse a vault this release does not read, and never
# wait or print a note

def command(job, capsys, *argv):
	'''history or restore of job as typed: (exit status, stdout, stderr).'''
	capsys.readouterr()
	code = rv.run_command([*argv, '--rule', job.rule_path, '--state_dir', os.path.join(job.root, 'state')])
	out = capsys.readouterr()
	return code, out.out, out.err


def test_history_and_restore_refuse_a_054_vault_and_read_a_lost_staging_r_vault(job, capsys, tmp_path, monkeypatch):
	# FAILS: 68ffb80 reads T1's vault backward, by its chain link's text (history exits 0). T5: history and restore of T1's vault exit 1 with the
	# refusal and write nothing, also where its lists cannot be opened (its links tell); a vault on R that lost its database and staging is read
	# by its change lists, or by its links where those cannot be opened, with nothing written; a staging look that fails is the commands' 'cannot
	# be read' line, exit 1, no traceback
	rel, version = hand_made_054(job)
	write_rule(job)
	before = untouched(job.job_vault)
	refusal = f'The vault {job.job_vault} is not read by this release: {not_on_r(job.job_vault, rel, version)}'
	code, out, err = command(job, capsys, 'history', os.path.join(job.monitor, rel))
	assert (code, err.splitlines()) == (rv.EXIT_COMMAND_FAILED, [refusal])
	dest = tmp_path / 'out'
	dest.mkdir()
	code, out, err = command(job, capsys, 'restore', os.path.join(job.monitor, rel), str(dest), '--version', '1')
	assert (code, err.splitlines()) == (rv.EXIT_COMMAND_FAILED, [refusal])
	assert os.listdir(dest) == [] and untouched(job.job_vault) == before
	# the same vault, none of its lists to be opened
	real = open
	lists = [version.change_list for version in rv.list_versions(job.job_vault)]
	def refused(path, *args, **kwargs):
		if path in lists:
			raise OSError(errno.EACCES, os.strerror(errno.EACCES), path)
		return real(path, *args, **kwargs)
	with monkeypatch.context() as patched:
		patched.setattr(rv, 'open', refused, raising=False)
		code, out, err = command(job, capsys, 'history', os.path.join(job.monitor, rel))
	assert (code, err.splitlines()) == (rv.EXIT_COMMAND_FAILED, [refusal])
	# on R, its database and staging lost
	r_job = create_job(str(tmp_path / 'r'))
	seed_monitor(r_job, {'a/x.txt': 'x1', 'b.txt': 'b'})
	run_backup(r_job)
	seed_monitor(r_job, {'a/x.txt': 'x2'})
	run_backup(r_job, OrderedDict([event_entry(r_job, 'a/x.txt', 'modify')]))
	write_rule(r_job)
	vault = r_job.job_vault
	for name in (rv.MANIFEST_FILE_NAME, rv.MANIFEST_FILE_NAME + '-journal'):
		os.remove(os.path.join(vault, name))
	staging = rv.staging_path(vault)
	shutil.rmtree(staging)
	newest = rv.list_versions(vault)[-1].change_list
	before = untouched(vault)
	path = os.path.join(r_job.monitor, 'a/x.txt')
	code, out, err = command(r_job, capsys, 'history', path)
	# the rows of x.txt's history (final review, t43-1: only a non-empty output was asserted), newest first
	assert (code, err) == (0, '') and history_rows(out) == [('V1', 'modified'), ('V0', 'oldest kept copy')], out
	dest = tmp_path / 'r_out'
	dest.mkdir()
	code, out, err = command(r_job, capsys, 'restore', path, str(dest), '--version', '0')
	assert (code, err) == (0, '')
	with open(dest / 'x.txt') as f:
		assert f.read() == 'x1'
	assert untouched(vault) == before
	# a staging look that fails: the commands' own line, no traceback
	with monkeypatch.context() as patched:
		failing_at(patched, 'lstat', staging, calls=[])
		code, out, err = command(r_job, capsys, 'history', path)
	assert (code, err.splitlines()) == (rv.EXIT_COMMAND_FAILED, [f'The vault {vault} cannot be read: cannot read {staging} to tell the layout of {vault}: {os.strerror(errno.EIO)}'])
	# the newest list cannot be opened: history reads the vault all the same
	def opening(path, *args, **kwargs):
		if path == newest:
			raise OSError(errno.EIO, os.strerror(errno.EIO), path)
		return real(path, *args, **kwargs)
	with monkeypatch.context() as patched:
		patched.setattr(rv, 'open', opening, raising=False)
		code, out, err = command(r_job, capsys, 'history', path)
	# exit 1 by the warning of the list, as for any list that history cannot read
	assert history_rows(out)[-1:] == [('V0', 'oldest kept copy')] and 'the change list of V1 cannot be read' in err and 'to tell the layout' not in err, (code, out, err)


def history_rows(out) -> list:
	'''(version, what) of each row of a history's output, after its header: 'V1  <date> <time>  modified  2 B' is ('V1', 'modified').'''
	return [(row.split('  ')[0], row.split('  ')[2]) for row in out.splitlines()[1:]]


@pytest.mark.parametrize('name', ['history', 'restore'])
def test_a_vault_this_release_does_not_read_is_refused_before_its_versions_are_listed(job, capsys, tmp_path, monkeypatch, name):
	# FAILS: on 3321280 history and restore list the versions (and wait for a batch that runs) before vault_reading() refuses, so a listing
	# that fails (here a stand-in raising EIO) is the command's 'cannot be read' line in place of the refusal: the assert on the line. The
	# refusal comes first, and the listing is never made of such a vault
	rel, version = hand_made_054(job)
	write_rule(job)
	listings = []
	def failing(*args, **kwargs):
		listings.append(args)
		raise OSError(errno.EIO, os.strerror(errno.EIO))
	monkeypatch.setattr(rv, 'versions_of_a_batch', failing)
	monkeypatch.setattr(rv, 'list_versions', failing)
	dest = tmp_path / 'out'
	dest.mkdir()
	argv = [os.path.join(job.monitor, rel)] + ([str(dest), '--version', '1'] if name == 'restore' else [])
	code, out, err = command(job, capsys, name, *argv)
	assert (code, err.splitlines()) == (rv.EXIT_COMMAND_FAILED,
		[f'The vault {job.job_vault} is not read by this release: {not_on_r(job.job_vault, rel, version)}'])
	assert listings == []
	# the stand-ins are reached by a vault this release reads (final review, t43-2: `listings == []` held vacuously if the call were renamed,
	# and a listing made by another call passed): the same command on an R vault meets the listing's failure
	r_job = create_job(str(tmp_path / 'r'))
	seed_monitor(r_job, {'a/x.txt': 'x1'})
	run_backup(r_job)
	write_rule(r_job)
	dest = tmp_path / 'r_out'
	dest.mkdir()
	code, out, err = command(r_job, capsys, name, os.path.join(r_job.monitor, 'a/x.txt'), *([str(dest), '--version', '0'] if name == 'restore' else []))
	assert code == rv.EXIT_COMMAND_FAILED and listings, (code, err)


# a writer killed in its transaction once its cache spilled: SQLite synced the journal, its header's magic written, and wrote pages into the
# database, so the journal left is hot (a journal never synced has a zeroed header, which no reader rolls back)
KILLED_WRITER = '''
import os, sqlite3, sys
conn = sqlite3.connect(sys.argv[1], isolation_level=None)
conn.execute('PRAGMA journal_mode = TRUNCATE')
conn.execute('PRAGMA cache_size = 2')
conn.execute('BEGIN IMMEDIATE')
conn.execute('CREATE TABLE ballast(data BLOB)')
for _ in range(64):
	conn.execute('INSERT INTO ballast VALUES (?)', (os.urandom(4096),))
os._exit(9)
'''
# the first bytes of a rollback journal's header once it is synced
JOURNAL_MAGIC = bytes.fromhex('d9d505f920a163d7')


@pytest.mark.parametrize('case', ['unread', 'locked', 'none', 'malformed', 'hot journal'])
def test_a_database_that_cannot_be_read_is_judged_by_staging_and_lists(vault, case, tmp_path, monkeypatch, capsys):
	# FAILS: 68ffb80 prints its note for a database it cannot read (an error, a hot journal) and waits on a locked one, and with no database, or
	# one that is no database, reads the vault by its links' text either way (backward), a 0.54 vault's chain links followed. T6, from 0.55.9's test_a_manifest_that_cannot_be_asked_says_so: a database that cannot be
	# read now (an error, a lock held by another connection, none, a file that is no database, a hot journal a killed writer left) counts as no
	# layout: the vault is judged by staging and lists, with no note and no wait; a vault with T1's chain links and no staging is refused, the
	# text saying its database gives no layout. The command's read opens the database read-only: the hot journal is still there after it. The
	# lock's holders are made once everything else is set up and let go right after the reads, never on a clock the reads must beat; a
	# threading.Timer(30.0, ...) lets them go in any case, 30 s being far more than the reads take, so the run on 0.55.9 (which waits for the
	# lock one 0.1 s try (RESTORE_WAIT_SECONDS) after another, for as long as the holder keeps it) ends with its wait line once the Timer lets
	# the holder go, and never hangs
	forward_chain(vault, 1, 3, {'a/x': 'held'})
	chained = str(tmp_path / 'chained')
	os.mkdir(chained)
	chain_vault(chained)
	for job_vault in (vault, chained):
		database = os.path.join(job_vault, rv.MANIFEST_FILE_NAME)
		if case == 'malformed':
			with open(database, 'w') as f:
				f.write('not a database, and long enough to be read as one' * 40)
		elif case != 'none':
			# R's records its layout; the 0.54 vault's records none, so a read that gets through after all judges it alike
			if job_vault == vault:
				record_layout(job_vault, 'r')
			else:
				rv.VaultManifest(job_vault).close()
	journal = os.path.join(vault, rv.MANIFEST_FILE_NAME + '-journal')
	if case == 'hot journal':
		subprocess.run([sys.executable, '-c', KILLED_WRITER, os.path.join(vault, rv.MANIFEST_FILE_NAME)])
		with open(journal, 'rb') as f:
			hot = f.read()
		assert hot.startswith(JOURNAL_MAGIC), 'the killed writer left no hot journal'
	holders, timers, connects = [], [], []
	calls = []
	if case == 'unread':
		def refuse(*args, **kwargs):
			calls.append(args)
			raise sqlite3.OperationalError('disk I/O error')
		monkeypatch.setattr(rv.sqlite3, 'connect', refuse)
	staging = rv.staging_path(vault)
	try:
		# the lock's holders, after the setup, made inside the try (final review, t43-4: a second BEGIN that raised left the first lock and its
		# timer up): each lets go at the end of the test, or at 30 s on its own
		if case == 'locked':
			for job_vault in (vault, chained):
				holders.append(sqlite3.connect(os.path.join(job_vault, rv.MANIFEST_FILE_NAME), isolation_level=None, check_same_thread=False))
				holders[-1].execute('BEGIN EXCLUSIVE')
				# made and started once the lock is held: a timer never started cannot be joined below, which a BEGIN that raised would leave
				timers.append(threading.Timer(30.0, holders[-1].close))
				timers[-1].start()
			# the commands' reads wait for no lock: each opens the database with a timeout of 0 (final review, t43-3: the absence of the word
			# 'Waiting' was all that was checked, which a silent busy wait shorter than the holders' 30 s passes)
			real_connect = rv.sqlite3.connect
			def recording(*args, **kwargs):
				connects.append(kwargs.get('timeout'))
				return real_connect(*args, **kwargs)
			monkeypatch.setattr(rv.sqlite3, 'connect', recording)
		os.mkdir(staging)
		capsys.readouterr()
		reading = rv.vault_reading(vault)
		err = capsys.readouterr().err
		assert 'Note:' not in err and 'Waiting' not in err, err
		assert rv.layout_refusal(vault, *rv.read_command_layout(vault), command=True)[0] is None
		os.rmdir(staging)
		rv.vault_reading(vault)
		assert rv.layout_refusal(vault, *rv.read_command_layout(vault), command=True)[0] is None
		with pytest.raises(rv.CommandError) as refused:
			rv.vault_reading(chained)
		# the commands' one read, which never waits or prints: no layout and no conversion begun
		layout = rv.read_command_layout(vault)
	finally:
		for timer in timers:
			timer.cancel()
			timer.join()
		for holder in holders:
			holder.close()
	assert refused.value.code == rv.EXIT_COMMAND_FAILED and 'gives no layout' in refused.value.message
	assert layout == (None, False)
	if case == 'locked':
		assert connects and set(connects) == {0}, connects
	assert capsys.readouterr().err == ''
	# nothing made: no staging, and the journal as the killed writer left it
	assert not os.path.lexists(staging) and not os.path.lexists(rv.staging_path(chained))
	if case == 'hot journal':
		with open(journal, 'rb') as f:
			assert f.read() == hot
	if case == 'unread':
		assert calls
