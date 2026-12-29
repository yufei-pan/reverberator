'''
0.55.6 (spec section 5, D4): an entry whose path in the vault Linux would refuse (more than PATH_LIMIT, 4,095 bytes), or whose copy's
temporary path would (its folder's path plus PARTIAL_COPY_EXTRA, so a folder of 4,041 bytes and more), is left out of the version
before anything is written, with one NOT BACKED UP line a batch, and the rest of the batch is backed up; a folder left out takes all under
it. A delete of an entry the version already holds past the limit (V9's 4,095 bytes are V10's 4,096) leaves it there, with its line, and a
batch whose every entry is left out makes no version.

The vault stays short, as SQLite opens no database at a path of more than 504 bytes: the monitored tree is deep instead, in names of 200
bytes (deep_folder()), so an entry reaches the limit in the vault, whose version folder's path is 32 bytes longer than the monitored
root's, while its monitored path stays under it.
'''
import builtins
import datetime
import errno
import json
import os
import shutil
import stat
import subprocess
import sys
import threading
import time
from collections import OrderedDict, deque
from types import SimpleNamespace

import pytest

import reverberator as rv
from tests import version_view_ground_truth as view_truth
from tests.crash_child import CHILD_ANSWER_SECONDS, in_child, retry, run_do_backup
from tests.harness import (a_mode_other_than, change_list_of, committed_versions, event_entry, header_counter, on_folder_open, reads_the_file_before,
	run_backup, seed_monitor, tracked_manifest, wait_until, write_rule)
from tests.test_r_scan import root_records
from tests.vault_oracle import read_view

pytestmark = pytest.mark.unit

TOO_LONG = 'its path in the vault would be longer than Linux takes (4,095 bytes); '
LEFT_OUT = TOO_LONG + 'left out of this version'
KEPT = TOO_LONG + 'this version keeps it'
PAST = KEPT + (', past the limit (left by an older release, or by a vault moved to a longer path): a change in its folder can fail the '
	"job's backups until the vault's path is short enough to hold it again")


@pytest.fixture(autouse=True)
def _fast(poll_fast):
	return poll_fast


def version_bytes(job, number=0):
	'''The length in bytes of the path of the job's version folder of number, whose timestamp has a fixed width.'''
	stamp = datetime.datetime.now().astimezone().strftime(rv.VAULT_TIMESTAMP_FORMAT)
	return len(os.fsencode(os.path.join(job.job_vault, f'V{number}--{stamp}')))


def deep_folder(job, length, number=0, name='d'):
	'''A monitored folder, made, of names of 200 bytes and a last one of up to 201, whose path in the job's version number is length bytes.'''
	room = length - version_bytes(job, number) - 1
	parts = []
	while room > 201:
		parts.append(name * 200)
		room -= 201
	parts.append(name * room)
	folder = os.path.join(job.monitor, *parts)
	os.makedirs(folder)
	assert version_bytes(job, number) + len(os.fsencode(folder)) - len(os.fsencode(job.monitor)) == length
	return folder


def rel_of(job, path):
	return os.path.relpath(path, job.monitor)


def names_the_row_past(failure, job, file):
	'''
	A batch that met a row already past the limit failed with a line that names the file's path in the version and the kernel's refusal, and says
	nothing of a next attempt that goes on (none can, R21). Which call meets the path depends on the vault filesystem's link limit: where the forward
	link's text does not fit ( XFS takes links up to 1,023 bytes ) the unfold's write of the link is refused, and it holds the file itself, so
	keep_entry()'s lstat of the file's path in the tree is the call that fails, and record() names it ( "recording <rel> in <version> failed: ..." );
	where it fits ( tmpfs, ext4, f2fs ) it is the look at the file's forward link, which fails the attempt with the version look's line
	'''
	text, rel = str(failure), rel_of(job, file)
	if text.startswith('recording '):
		assert text.startswith(f'recording {rel} in ') and 'File name too long' in text, text
	else:
		assert text.startswith('cannot look at ') and f'/{rel} in the version: File name too long; its path is ' in text, text
		assert "bytes, past the limit of 4,095, so no attempt can look at it: every attempt fails until the vault's path is short enough to hold it again" in text, text
	assert 'next attempt' not in text, text


def backup(job, *entries, **options):
	return run_backup(job, OrderedDict(event_entry(job, *entry) for entry in entries), **options)


def as_daemon(job, *events, **options):
	'''
	One batch as the daemon runs it, of the moves (path, source) and the deletes (path, None) given, in order, a folder's path ending with /
	(the caller says what the entry is: the tree may not hold it any more, as a delete's): its entries from the raw events, as the watcher
	gives them (no trailing / in the paths, the events' times from now on, a thousandth of a second apart), verified at the places they touched.
	'''
	now = time.monotonic()
	raw = [rv.ChangeEvent(now + i * 0.001, path.endswith('/'), 'delete' if source is None else 'move', path.rstrip('/'), source) for i, (path, source) in enumerate(events)]
	return run_backup(job, rv.change_events_to_backup_entries(deque(raw), job.monitor), touched=rv.touched_scopes(raw, job.monitor), **options)


def listed(version, job, folder):
	'''The names the version holds in the folder of the monitored folder's place, listed through a handle, as a path past the limit names nothing.'''
	fd = os.open(os.path.join(version, rel_of(job, folder)), os.O_RDONLY | os.O_DIRECTORY)
	try:
		return sorted(os.listdir(fd))
	finally:
		os.close(fd)


def read_in(version, job, folder, name):
	'''The text of the file name the version holds in the folder of the monitored folder's place, read through the folder's handle.'''
	fd = os.open(os.path.join(version, rel_of(job, folder)), os.O_RDONLY | os.O_DIRECTORY)
	try:
		file_fd = os.open(name, os.O_RDONLY, dir_fd=fd)
		try:
			return os.read(file_fd, 1 << 16).decode()
		finally:
			os.close(file_fd)
	finally:
		os.close(fd)


def read(path):
	with open(path, encoding='utf-8') as f:
		return f.read()


def write(path, content):
	with open(path, 'w', encoding='utf-8') as f:
		f.write(content)


def not_backed_up_in(text):
	'''{path: [the rest of each NOT BACKED UP line of it]} of text.'''
	found = {}
	for line in text.splitlines():
		if 'NOT BACKED UP: ' in line:
			path, _, rest = line.split('NOT BACKED UP: ', 1)[1].partition(': ')
			found.setdefault(path, []).append(rest)
	return found


def not_backed_up(capsys):
	'''{path: [the rest of each NOT BACKED UP line of it]} of what was logged since the last read.'''
	out = capsys.readouterr()
	return not_backed_up_in(out.out + out.err)


def name_lines(capsys, vault=None, strict=False) -> dict:
	'''
	{path as printed: the cause its NOT BACKED UP line gives, the text after the path's ": " up to the first "; "} of what was logged since
	the last read: a test's key is rv.shown(path), as job_log() prints through shown(). A path with two lines fails here, so each test checks
	one line a path. First, that nothing failed: no traceback, no UNREADABLE line, and no "cannot look at" line in any case; with vault
	(name_limited_vault()'s), also no write the vault refused (writes_refused()), and no probe folder left in the job vault's staging; with
	strict, that every [ERROR] line is a NOT BACKED UP line (a failed copy of an owner or of metadata is logged at error level, with none of
	the words above). A fresh vault's first backup logs its first-version line at the default level, and one whose staging folder was there
	(versions removed, a first backup cut) at error level (round 0.56, spec section 20), so a step in which the daemon read such a vault as
	new fails here.
	'''
	out = capsys.readouterr()
	text = out.out + out.err
	assert 'Traceback' not in text, text
	assert 'UNREADABLE' not in text, text
	assert 'cannot look at' not in text.lower(), text
	if strict:
		other = [line for line in text.splitlines() if '[ERROR]' in line and 'NOT BACKED UP: ' not in line]
		assert other == [], other
	if vault is not None:
		assert writes_refused(vault) == []
		assert probe_folders_left(vault) == []
	found = {}
	for line in text.splitlines():
		if 'NOT BACKED UP: ' in line:
			path, _, rest = line.split('NOT BACKED UP: ', 1)[1].partition(': ')
			assert path not in found, f'two NOT BACKED UP lines of {path}: {found[path]!r} and {rest!r}'
			found[path] = rest.partition('; ')[0]
	return found


# the os functions name_limited_vault() stands in that take one path, those of them that only look, and those that take two
ONE_PATH = ('lstat', 'stat', 'readlink', 'scandir', 'listdir', 'getxattr', 'listxattr', 'mkdir', 'rmdir', 'unlink', 'remove', 'chmod', 'chown',
	'lchown', 'utime', 'setxattr', 'removexattr')
LOOKS = ('lstat', 'stat', 'readlink', 'scandir', 'listdir', 'getxattr', 'listxattr', 'open')
TWO_PATHS = ('rename', 'replace', 'link')


# the start of the name of the folder the vault's probe makes in its staging for each name it asks about (VaultNames.probe(), [Q48] [Q55])
PROBE_PREFIX = '.name-probe-'


def in_probe_folder(vault, path) -> bool:
	'''Whether path, absolute, is directly in a probe folder of name_limited_vault()'s job vault: a folder of PROBE_PREFIX's name in its staging.'''
	folder = os.path.dirname(path)
	return os.path.dirname(folder) == rv.staging_path(vault.job_vault) and os.path.basename(folder).startswith(PROBE_PREFIX)


def writes_refused(vault) -> list:
	'''
	The calls name_limited_vault() refused that write (mkdir, an open for writing, rename, replace, link, symlink, the metadata calls, unlink,
	remove, rmdir, a command), as (call, path): what a door that leaves a long name out never makes. But the probe's create, in a probe folder
	of the job vault's staging ([Q48] [Q55]): its refusal is the vault's answer it asks for.
	'''
	return [(call, path) for call, path in vault.refused if call not in LOOKS and not (call == 'open to write' and in_probe_folder(vault, path))]


def probes(vault) -> list:
	'''
	The names the vault was asked about by its probe ([Q48] [Q55]) since the last call, sorted, as str: each create name_limited_vault() saw in a
	probe folder of the job vault's staging, refused or not. The creates seen are then forgotten, so each call reads one batch's.
	'''
	asked = sorted(os.path.basename(path) for path in vault.creates if in_probe_folder(vault, path))
	vault.creates.clear()
	return asked


def probe_folders_left(vault) -> list:
	'''The probe folders name_limited_vault()'s job vault's staging holds.'''
	staging = rv.staging_path(vault.job_vault)
	return [name for name in (os.listdir(staging) if os.path.isdir(staging) else []) if name.startswith(PROBE_PREFIX)]


def matched(job):
	'''The vault's matched time: (the version it is recorded for, ns), or None.'''
	manifest = rv.VaultManifest(job.job_vault)
	try:
		return manifest.matched
	finally:
		manifest.close()


def tracked(job, rel):
	manifest = rv.VaultManifest(job.job_vault)
	try:
		return manifest.lookup(rel) is not None
	finally:
		manifest.close()


def test_a_link_whose_vault_path_is_4096_bytes_is_left_out_and_the_batch_commits(job, capsys):
	# fails on main: "JobFailure: recording ... failed: [Errno 36] File name too long", at every attempt
	seed_monitor(job, {'a': 'a'})
	folder = deep_folder(job, 4000)
	run_backup(job)
	link = os.path.join(folder, 'l' * 95)
	os.symlink('target', link)
	write(os.path.join(job.monitor, 'a'), 'a2')
	capsys.readouterr()
	versions = backup(job, ('a', 'modify'), (rel_of(job, link), 'create'))
	assert len(versions) == 2 and read(os.path.join(versions[-1], 'a')) == 'a2'
	assert listed(versions[-1], job, folder) == [] and not tracked(job, rel_of(job, link))
	assert not_backed_up(capsys) == {link: [LEFT_OUT]}


def test_a_file_in_a_folder_whose_vault_path_is_4041_bytes_is_left_out(job, capsys):
	# fails on main: "JobFailure: copying ... into the vault failed: cp: cannot create regular file ...: File name too long". Its
	# attribute change later is left out too ( fails without the rule at the replay's attrib branch: its copy, as no record vouches )
	seed_monitor(job, {'a': 'a'})
	folder = deep_folder(job, 4041)
	run_backup(job)
	file = os.path.join(folder, 'f')
	write(file, 'f')
	write(os.path.join(job.monitor, 'a'), 'a2')
	capsys.readouterr()
	versions = backup(job, ('a', 'modify'), (rel_of(job, file), 'create'))
	assert len(versions) == 2 and read(os.path.join(versions[-1], 'a')) == 'a2'
	assert listed(versions[-1], job, folder) == [] and not tracked(job, rel_of(job, file))
	assert not_backed_up(capsys) == {file: [LEFT_OUT]}
	os.chmod(file, 0o600)
	write(os.path.join(job.monitor, 'a'), 'a3')
	versions = backup(job, ('a', 'modify'), (rel_of(job, file), 'attrib'))
	assert len(versions) == 3 and read(os.path.join(versions[-1], 'a')) == 'a3' and listed(versions[-1], job, folder) == []
	assert not_backed_up(capsys) == {file: [LEFT_OUT]}


def test_a_file_in_a_folder_at_4040_bytes_is_backed_up(job):
	# pin: its copy's temporary path is 4,095 bytes, which Linux takes
	seed_monitor(job, {'a': 'a'})
	folder = deep_folder(job, 4040)
	run_backup(job)
	file = os.path.join(folder, 'f')
	write(file, 'f')
	versions = backup(job, (rel_of(job, file), 'create'))
	assert len(versions) == 2 and read_in(versions[-1], job, folder, 'f') == 'f' and tracked(job, rel_of(job, file))


def test_a_first_version_leaves_a_link_a_file_and_a_folder_out(job, capsys):
	# fails on main (no V0 ever: the link's copy is put in place at 4,096 bytes, the file's partial copy is refused): V0 commits without
	# them, one line each, and a folder past the limit is not walked into: one line for it, none for its file
	seed_monitor(job, {'a': 'a'})
	link_folder = deep_folder(job, 4000)
	link = os.path.join(link_folder, 'l' * 95)
	os.symlink('target', link)
	file_folder = deep_folder(job, 4041, name='e')
	file = os.path.join(file_folder, 'f')
	write(file, 'f')
	holder = deep_folder(job, 4000, name='g')
	past = os.path.join(holder, 'h' * 96)
	os.mkdir(past)
	write(os.path.join(past, 'x'), 'x')
	capsys.readouterr()
	versions = run_backup(job)
	assert len(versions) == 1 and read(os.path.join(versions[0], 'a')) == 'a'
	assert listed(versions[0], job, link_folder) == listed(versions[0], job, file_folder) == listed(versions[0], job, holder) == []
	assert not any(tracked(job, rel_of(job, path)) for path in (link, file)) and not tracked(job, rel_of(job, past) + '/')
	assert not_backed_up(capsys) == {link: [LEFT_OUT], file: [LEFT_OUT], past: [LEFT_OUT]}


@pytest.mark.parametrize('created', ['itself', 'in_a_new_folder'])
def test_a_folder_whose_vault_path_passes_the_limit_is_left_out_with_all_under_it(job, capsys, created):
	# fails on main: its folder made in the version at 4,097 bytes. Created itself (copy_path()'s rule) or in a new folder's copy walk
	# (the walk's: nothing under it copied, as under a folder that could not be made): none of it in the version, one line, for the folder
	seed_monitor(job, {'a': 'a'})
	holder = deep_folder(job, 4000)
	run_backup(job)
	if created == 'in_a_new_folder':
		top = os.path.join(holder, 'new')
		os.mkdir(top)
		write(os.path.join(top, 'kept'), 'k')
		past = os.path.join(top, 'h' * 92)
	else:
		past = os.path.join(holder, 'h' * 96)
	os.mkdir(past)
	write(os.path.join(past, 'x'), 'x')
	os.mkdir(os.path.join(past, 's'))
	write(os.path.join(past, 's', 'y'), 'y')
	write(os.path.join(job.monitor, 'a'), 'a2')
	capsys.readouterr()
	versions = backup(job, ('a', 'modify'), (rel_of(job, past if created == 'itself' else top) + '/', 'create'))
	assert len(versions) == 2 and read(os.path.join(versions[-1], 'a')) == 'a2'
	if created == 'itself':
		assert listed(versions[-1], job, holder) == []
	else:
		assert listed(versions[-1], job, holder) == ['new'] and listed(versions[-1], job, top) == ['kept']
		assert read_in(versions[-1], job, top, 'kept') == 'k'
	assert not tracked(job, rel_of(job, past) + '/') and not tracked(job, rel_of(job, os.path.join(past, 'x')))
	assert not_backed_up(capsys) == {past: [LEFT_OUT]}


@pytest.mark.parametrize('only', ['link', 'file', 'folder'])
def test_a_batch_of_only_an_entry_left_out_makes_no_version(job, capsys, only):
	# fails on main (fails the attempt): the check before the hand-over takes the rule first, with no syscall, and drops it with its line
	seed_monitor(job, {'a': 'a'})
	folder = deep_folder(job, 4041 if only == 'file' else 4000)
	versions = run_backup(job)
	if only == 'link':
		entry = os.path.join(folder, 'l' * 95)
		os.symlink('target', entry)
	elif only == 'file':
		entry = os.path.join(folder, 'f')
		write(entry, 'f')
	else:
		entry = os.path.join(folder, 'h' * 96)
		os.mkdir(entry)
		write(os.path.join(entry, 'x'), 'x')
	counter = header_counter(job.job_vault)
	capsys.readouterr()
	assert backup(job, (rel_of(job, entry) + ('/' if only == 'folder' else ''), 'create')) == versions
	assert header_counter(job.job_vault) == counter
	assert not_backed_up(capsys) == {entry: [LEFT_OUT]}


def test_a_full_comparison_meeting_only_an_entry_left_out_makes_no_version(job, capsys):
	# the comparison finds it untracked each time, and the check drops it with its line, once a batch
	seed_monitor(job, {'a': 'a'})
	folder = deep_folder(job, 4041)
	versions = run_backup(job)
	file = os.path.join(folder, 'f')
	# its folder's times kept, so the file is the only difference the comparison finds
	times = os.stat(folder)
	write(file, 'f')
	os.utime(folder, ns=(times.st_atime_ns, times.st_mtime_ns))
	capsys.readouterr()
	for _ in range(2):
		assert run_backup(job) == versions
		assert not_backed_up(capsys) == {file: [LEFT_OUT]}


def test_the_verification_of_a_batch_meets_what_it_left_out_and_logs_it_once(job, capsys):
	# fails on main ("JobFailure: recording ... failed: [Errno 36] File name too long"). As the daemon runs a batch: its touched scopes are
	# compared with the tree after the replay, which finds the entries left out untracked again: their fixes are left out by the same
	# rule, with no second line, and the batch commits the rest
	seed_monitor(job, {'a': 'a'})
	folder = deep_folder(job, 4000)
	run_backup(job)
	link = os.path.join(folder, 'l' * 95)
	os.symlink('target', link)
	past = os.path.join(folder, 'h' * 96)
	os.mkdir(past)
	write(os.path.join(past, 'x'), 'x')
	write(os.path.join(job.monitor, 'a'), 'a2')
	events = [rv.ChangeEvent(float(i), is_dir, event, path, None) for i, (event, path, is_dir) in
		enumerate([('modify', os.path.join(job.monitor, 'a'), False), ('create', link, False), ('create', past, True)])]
	capsys.readouterr()
	versions = run_backup(job, rv.change_events_to_backup_entries(deque(events), job.monitor), touched=rv.touched_scopes(events, job.monitor))
	assert len(versions) == 2 and read(os.path.join(versions[-1], 'a')) == 'a2' and listed(versions[-1], job, folder) == []
	assert not_backed_up(capsys) == {link: [LEFT_OUT], past: [LEFT_OUT]}


def test_a_move_to_a_path_past_the_limit_takes_its_source_out_and_leaves_it_out(job, capsys):
	# fails on main: "JobFailure: recording ... failed: [Errno 36] File name too long" at the rename's record of its target. A move one
	# of whose paths passes is replayed as the delete of its source and the copy to its target, each under the rule
	seed_monitor(job, {'a': 'a', 'x': 'x'})
	folder = deep_folder(job, 4000)
	run_backup(job)
	target = os.path.join(folder, 'm' * 95)
	os.rename(os.path.join(job.monitor, 'x'), target)
	capsys.readouterr()
	versions = backup(job, (rel_of(job, target), 'move', 'x'))
	assert len(versions) == 2 and not os.path.lexists(os.path.join(versions[-1], 'x')) and listed(versions[-1], job, folder) == []
	assert not tracked(job, 'x') and not tracked(job, rel_of(job, target))
	assert not_backed_up(capsys) == {target: [LEFT_OUT]}


@pytest.mark.parametrize('changed', ['nothing', 'mode'])
def test_a_file_moved_into_a_folder_at_4041_bytes_is_renamed_there(job, capsys, changed):
	# pin: for 'nothing', a rename writes no temporary name, so its own path, which fits, is all the rule measures. With its mode changed
	# after the move, without Only Sync Attributes, the copy it would take is left out with its line ( fails without that: the copy's
	# temporary path passes the limit, "JobFailure: copying ... into the vault failed" ), and the version keeps the moved file
	seed_monitor(job, {'a': 'a', 'x': 'x'})
	folder = deep_folder(job, 4041)
	run_backup(job, only_sync_attributes=False)
	target = os.path.join(folder, 'r' * 20)
	os.rename(os.path.join(job.monitor, 'x'), target)
	if changed == 'mode':
		os.chmod(target, 0o600)
	capsys.readouterr()
	versions = backup(job, (rel_of(job, target), 'move', 'x'), only_sync_attributes=False)
	assert len(versions) == 2 and not os.path.lexists(os.path.join(versions[-1], 'x'))
	assert listed(versions[-1], job, folder) == ['r' * 20] and read_in(versions[-1], job, folder, 'r' * 20) == 'x' and tracked(job, rel_of(job, target))
	assert not_backed_up(capsys) == ({} if changed == 'nothing' else {target: [LEFT_OUT]})


def test_on_a_pool_nothing_left_out_is_recorded_before_the_batch(job, fake_pool, capsys):
	# fails without the rule in the records a pool's batch makes first ( pre_record() ): "JobFailure: recording in ... before the batch
	# writes ... failed: [Errno 36] File name too long", for the link and the move's target, before the replay asks the rule
	fake_pool.add(job.vault, ['a', 'b'])
	seed_monitor(job, {'a': 'a', 'x': 'x'})
	folder = deep_folder(job, 4000)
	run_backup(job)
	link = os.path.join(folder, 'l' * 95)
	os.symlink('target', link)
	target = os.path.join(folder, 'm' * 95)
	os.rename(os.path.join(job.monitor, 'x'), target)
	write(os.path.join(job.monitor, 'a'), 'a2')
	capsys.readouterr()
	versions = backup(job, ('a', 'modify'), (rel_of(job, link), 'create'), (rel_of(job, target), 'move', 'x'))
	assert len(versions) == 2 and read(os.path.join(versions[-1], 'a')) == 'a2' and not os.path.lexists(os.path.join(versions[-1], 'x'))
	assert listed(versions[-1], job, folder) == []
	assert not_backed_up(capsys) == {link: [LEFT_OUT], target: [LEFT_OUT]}


def drop_rule_count(job):
	'''The vault database's rule_count key removed, as a vault an older release wrote has none.'''
	manifest = rv.VaultManifest(job.job_vault)
	try:
		manifest.begin()
		manifest.conn.execute("DELETE FROM meta WHERE key = 'rule_count'")
		manifest.commit()
	finally:
		manifest.close()


def as_0556(patch):
	'''
	Backups made as 0.55.6 made them, through patch (a monkeypatch context): the length rule counting the version written (length_rule_bytes()
	one number short, never below none), and no growth scan (growth_check() finds none due). Under the patched rule the check, counting from the
	newest version, takes V9's own length for the version written (one number on, made none), and the replay, counting from the version written,
	takes V10's (none on, kept at none): at a digit they differ, so a scan under it would count other rows past than its replay does; 0.55.6 ran
	none.
	'''
	real_rule = rv.length_rule_bytes
	patch.setattr(rv, 'length_rule_bytes', lambda version_path, pool_guard, job_vault, after=0: real_rule(version_path, pool_guard, job_vault, max(after - 1, 0)))
	patch.setattr(rv, 'growth_check', lambda *args, **options: None)


def held_at_4096_in_v10(job, monkeypatch):
	'''
	A file whose path in the vault is 4,095 bytes in V0 to V9 (a name of 100 bytes, so its copy's temporary path fits), then V10, made by a
	change elsewhere, where the same path is 4,096 bytes: (its folder, its monitored path). V0 to V10 are made as 0.55.6 made them (as_0556()),
	and the vault database then has no rule_count, as 0.55.6 writes none: the first batch after it that replays runs the growth scan, which
	names the file (PAST). From V10 on the version view oracle is set aside: it reads each version by path, and V10 holds an entry no path
	names.
	'''
	with monkeypatch.context() as patch:
		as_0556(patch)
		seed_monitor(job, {'a': 'a'})
		folder = deep_folder(job, 4095 - 101)
		file = os.path.join(folder, 'f' * 100)
		write(file, 'kept')
		versions = run_backup(job)
		assert len(os.fsencode(os.path.join(versions[0], rel_of(job, file)))) == 4095
		for number in range(1, 10):
			write(os.path.join(job.monitor, 'a'), f'a{number}')
			versions = backup(job, ('a', 'modify'))
		monkeypatch.setattr(rv, 'do_backup', view_truth._wrapped or rv.do_backup)
		write(os.path.join(job.monitor, 'a'), 'a10')
		versions = backup(job, ('a', 'modify'))
	assert len(versions) == 11 and len(os.fsencode(os.path.join(versions[-1], rel_of(job, file)))) == 4096
	# the tree holds it as it is: the rule applies when it changes
	assert listed(versions[-1], job, folder) == ['f' * 100] and read_in(versions[-1], job, folder, 'f' * 100) == 'kept'
	drop_rule_count(job)
	return folder, file


def test_an_entry_at_4095_bytes_in_v9_stays_in_v10_and_its_delete_keeps_it(job, monkeypatch, capsys):
	# fails on main: "JobFailure: recording ... failed: [Errno 36] File name too long" at the delete's record. Alone, its delete makes no
	# version; beside a change, the version commits and still holds it; one line each time: the check's at the lone delete, which replays
	# nothing, then the growth scan's ( a vault 0.55.6 wrote has no rule_count ), which names it before the replay's delete would
	folder, file = held_at_4096_in_v10(job, monkeypatch)
	versions = committed_versions(job)
	os.remove(file)
	capsys.readouterr()
	assert backup(job, (rel_of(job, file), 'delete')) == versions
	assert not_backed_up(capsys) == {file: [KEPT]}
	assert listed(versions[-1], job, folder) == ['f' * 100] and tracked(job, rel_of(job, file))
	write(os.path.join(job.monitor, 'a'), 'a11')
	versions = backup(job, (rel_of(job, file), 'delete'), ('a', 'modify'))
	assert len(versions) == 12 and read(os.path.join(versions[-1], 'a')) == 'a11'
	assert listed(versions[-1], job, folder) == ['f' * 100] and read_in(versions[-1], job, folder, 'f' * 100) == 'kept'
	assert not_backed_up(capsys) == {file: [PAST]}
	# the delete the rule kept is no change of V11 ( numbers from 0 ): no row in its list, and no line of history ( fails with the delete
	# branch's verdict removed: its row is then listed, and history says "changed" )
	kept = rv.list_versions(job.job_vault)
	assert rv.path_changes(kept[-1].change_list, file).row is None
	assert 11 not in [row.version.number for row in rv.file_history(job.job_vault, kept, job.monitor, rel_of(job, file))]


def test_a_move_both_of_whose_paths_pass_the_limit_makes_no_version(job, monkeypatch, capsys):
	# fails on main ( "JobFailure: recording ... failed" ): its source's delete is left out, as the version keeps it, and its copy to the
	# target too, so the version is as it was: the check drops it, with a line for each path
	folder, file = held_at_4096_in_v10(job, monkeypatch)
	versions = committed_versions(job)
	moved = os.path.join(folder, 'g' * 100)
	os.rename(file, moved)
	capsys.readouterr()
	assert backup(job, (rel_of(job, moved), 'move', rel_of(job, file))) == versions
	assert not_backed_up(capsys) == {file: [KEPT], moved: [LEFT_OUT]}
	assert listed(versions[-1], job, folder) == ['f' * 100] and tracked(job, rel_of(job, file)) and not tracked(job, rel_of(job, moved))


def test_the_length_rule_counts_bytes_not_characters():
	# review focus 5: names of 3-byte UTF-8 characters, and of bytes that are not UTF-8, measured by os.fsencode(): a rule counting
	# characters would let all of these through
	euro = '€' * 60
	assert len(os.fsencode(euro)) == 180
	version = 95
	for name in (euro, os.fsdecode(b'\xff' * 180)):
		# 21 names of 180 bytes and their slashes, 3,800 bytes, then ASCII to the length wanted
		rel = '/'.join([name] * 21)
		assert len(os.fsencode(rel)) == 3800
		at_4095 = rel + '/' + 'f' * (4095 - version - 1 - len(os.fsencode(rel)) - 1)
		assert len(os.fsencode(at_4095)) + version + 1 == 4095
		assert rv.vault_path_too_long(version, at_4095, False) is False
		assert rv.vault_path_too_long(version, at_4095 + 'f', False) is True
		# a folder of 4,040 and 4,041 bytes, with a copy's temporary path of 4,095 and 4,096
		folder_4040 = rel + '/' + 'd' * (4040 - version - 1 - len(os.fsencode(rel)) - 1)
		assert rv.vault_path_too_long(version, folder_4040 + '/x', True) is False
		assert rv.vault_path_too_long(version, folder_4040 + 'd/x', True) is True
		assert rv.vault_path_too_long(version, folder_4040 + 'd/x', False) is False


# ---- fix round 1 of Task 9


def left_out_folder_of_three_files(holder, name='h' * 96):
	'''A folder of name in holder, with three files in it: its path in the vault passes the limit when holder's is 4,000 bytes.'''
	past = os.path.join(holder, name)
	os.mkdir(past)
	for file in 'xyz':
		write(os.path.join(past, file), file)
	return past


def test_a_full_comparison_meeting_a_left_out_folder_gives_one_line_and_no_version(job, capsys):
	# review of Task 9, I1 (fails on d37e716: four lines each time, one for the folder and one for each of its files): a full comparison
	# gives each untracked entry its own create, and the check leaves out what the replay would and writes the lines it would: one, for the folder
	seed_monitor(job, {'a': 'a'})
	holder = deep_folder(job, 4000)
	versions = run_backup(job)
	# its folder's times kept, so the new folder is the only difference the comparison finds
	times = os.stat(holder)
	past = left_out_folder_of_three_files(holder)
	os.utime(holder, ns=(times.st_atime_ns, times.st_mtime_ns))
	capsys.readouterr()
	for _ in range(2):
		assert run_backup(job) == versions
		assert not_backed_up(capsys) == {past: [LEFT_OUT]}


def test_a_batch_of_a_left_out_folder_and_the_events_of_its_files_gives_one_line_and_no_version(job, capsys):
	# review of Task 9, I1 (fails on d37e716: four lines): the batch of a folder made and filled, whose entries the replay prunes under the folder's create
	seed_monitor(job, {'a': 'a'})
	holder = deep_folder(job, 4000)
	versions = run_backup(job)
	past = left_out_folder_of_three_files(holder)
	counter = header_counter(job.job_vault)
	capsys.readouterr()
	assert backup(job, (rel_of(job, past) + '/', 'create'), *((rel_of(job, os.path.join(past, file)), 'create') for file in 'xyz')) == versions
	assert header_counter(job.job_vault) == counter
	assert not_backed_up(capsys) == {past: [LEFT_OUT]}


def test_on_a_pool_a_touched_folder_past_the_limit_is_not_recorded(job, fake_pool, capsys):
	# review of Task 9, I2 (fails on d37e716: "JobFailure: recording in ... before the batch writes ... failed: [Errno 36] File name too
	# long"): a batch the daemon runs, with its touched scopes verified after the replay, whose events make a folder past the limit and a
	# file in it. The folders the batch's events touched are recorded in the version before on a pool (record_settled()), the folder
	# past the limit too, which no path of the version before names
	fake_pool.add(job.vault, ['a', 'b'])
	seed_monitor(job, {'a': 'a'})
	holder = deep_folder(job, 4000)
	run_backup(job)
	past = os.path.join(holder, 'h' * 96)
	os.mkdir(past)
	write(os.path.join(past, 'x'), 'x')
	write(os.path.join(job.monitor, 'a'), 'a2')
	events = [rv.ChangeEvent(float(i), is_dir, event, path, None) for i, (event, path, is_dir) in enumerate(
		[('modify', os.path.join(job.monitor, 'a'), False), ('create', past, True), ('create', os.path.join(past, 'x'), False)])]
	capsys.readouterr()
	versions = run_backup(job, rv.change_events_to_backup_entries(deque(events), job.monitor), touched=rv.touched_scopes(events, job.monitor))
	assert len(versions) == 2 and read(os.path.join(versions[-1], 'a')) == 'a2' and listed(versions[-1], job, holder) == []
	out = capsys.readouterr()
	assert not_backed_up_in(out.out + out.err) == {past: [LEFT_OUT]}
	# the sweep of the touched folder does not look at a path the rule leaves out whole: no error line for it (fails on 2c0159d: "Cannot
	# look at <version>/<folder>: [Errno 36] File name too long")
	assert 'Cannot look at' not in out.out + out.err


def test_a_first_version_holds_a_folder_at_exactly_4095_bytes(job, capsys):
	# review of Task 9, I3 (fails on d37e716: "OSError: [Errno 36] File name too long" from os.makedirs(), and no V0 ever): the rule lets a
	# folder of 4,095 bytes through, and the first version's walk made it by its rel, whose trailing / made the path 4,096 bytes
	seed_monitor(job, {'a': 'a'})
	folder = deep_folder(job, 4095)
	versions = run_backup(job)
	assert len(versions) == 1 and os.path.isdir(os.path.join(versions[0], rel_of(job, folder))) and tracked(job, rel_of(job, folder) + '/')
	assert not_backed_up(capsys) == {}


def test_a_move_from_an_entry_the_version_does_not_hold_to_a_path_left_out_makes_no_version(job, capsys):
	# review of Task 9, I4 (fails on d37e716: a version in which nothing changed): f in a folder of 4,041 bytes is left out (its copy's
	# temporary path passes), then mv f g: the replay renames nothing, as no row tracks f, and leaves g's copy out. The check takes it as
	# the create of g, which it is, so it drops it, with g's line and none for f, which the version never held
	seed_monitor(job, {'a': 'a'})
	folder = deep_folder(job, 4041)
	versions = run_backup(job)
	source = os.path.join(folder, 'f')
	write(source, 'f')
	assert backup(job, (rel_of(job, source), 'create')) == versions
	target = os.path.join(folder, 'g')
	os.rename(source, target)
	counter = header_counter(job.job_vault)
	capsys.readouterr()
	assert backup(job, (rel_of(job, target), 'move', rel_of(job, source))) == versions
	assert header_counter(job.job_vault) == counter
	assert not_backed_up(capsys) == {target: [LEFT_OUT]}


def test_a_move_between_two_paths_past_the_limit_that_the_version_never_held_logs_the_target_only(job, capsys):
	# review of Task 9, I4 (fails on d37e716: a "this version keeps it" line for the source, which the version never held)
	seed_monitor(job, {'a': 'a'})
	folder = deep_folder(job, 4000)
	versions = run_backup(job)
	source = os.path.join(folder, 'f' * 96)
	write(source, 'f')
	assert backup(job, (rel_of(job, source), 'create')) == versions
	target = os.path.join(folder, 'g' * 96)
	os.rename(source, target)
	capsys.readouterr()
	assert backup(job, (rel_of(job, target), 'move', rel_of(job, source))) == versions
	assert not_backed_up(capsys) == {target: [LEFT_OUT]}


def test_an_entry_left_out_whose_path_is_gone_gets_no_not_backed_up_line_from_the_check(job, capsys):
	# review of Task 9, same lines as I1 (fails on d37e716: the NOT BACKED UP line): a create of a file in a folder of 4,041 bytes, removed
	# before the batch ran. The replay says "Not tracking ...: source no longer exists" for such a path, and the check says the same
	seed_monitor(job, {'a': 'a'})
	folder = deep_folder(job, 4041)
	versions = run_backup(job)
	gone = os.path.join(folder, 'f')
	capsys.readouterr()
	assert backup(job, (rel_of(job, gone), 'create')) == versions
	out = capsys.readouterr()
	assert 'NOT BACKED UP' not in out.out + out.err
	assert f'Not tracking {rel_of(job, gone)}: source no longer exists' in out.out + out.err


@pytest.mark.parametrize('skip', ['no_skip_list', 'skip_list'])
@pytest.mark.parametrize('left_out', ['file', 'folder', 'in_a_new_folder'])
def test_the_size_estimate_charges_nothing_for_what_the_rule_leaves_out(job, monkeypatch, left_out, skip):
	# review of Task 9, I5 (fails on d37e716: the estimate charges the 1 MiB file, and a size limit prunes old versions for good to make
	# room for bytes never written): a batch of a change beside an entry the rule leaves out, a file in a folder of 4,041 bytes or a folder
	# past the limit with a file in it, whole or inside a new folder. The estimate is what the replay copies: a folder with all under it
	# left out, and a new folder's walk counts the rest of it, with a skip list's rels or without
	seed_monitor(job, {'a': 'a'})
	holder = deep_folder(job, 4041 if left_out == 'file' else 4000)
	options = {'skip_list': rv.SkipList(job.monitor, ['*.tmp'])} if skip == 'skip_list' else {}
	run_backup(job, **options)
	counted = [os.path.join(job.monitor, 'a')]
	if left_out == 'file':
		created = big = os.path.join(holder, 'f')
	elif left_out == 'folder':
		created = os.path.join(holder, 'h' * 96)
		os.mkdir(created)
		big = os.path.join(created, 'x')
	else:
		created = os.path.join(holder, 'new')
		os.mkdir(created)
		write(os.path.join(created, 'k'), 'k')
		os.mkdir(os.path.join(created, 'h' * 92))
		big = os.path.join(created, 'h' * 92, 'x')
		counted += [created, os.path.join(created, 'k')]
	with open(big, 'wb') as f:
		f.write(b'b' * (1 << 20))
	write(os.path.join(job.monitor, 'a'), 'a2')
	block = os.statvfs(job.job_vault).f_frsize
	expected = (sum(rv.vault_charge(os.lstat(path), block) for path in counted), len(counted))
	estimates = []
	real = rv.get_backup_size_inode
	monkeypatch.setattr(rv, 'get_backup_size_inode', lambda *args, **kwargs: estimates.append(real(*args, **kwargs)) or estimates[-1])
	backup(job, ('a', 'modify'), (rel_of(job, created) + ('' if left_out == 'file' else '/'), 'create'), **options)
	assert estimates == [expected]


def test_without_a_pool_a_link_at_4090_bytes_is_backed_up(job, capsys):
	# pin: (review of Task 9, I6) the length the next test's pool adds is the pool's alone
	seed_monitor(job, {'a': 'a'})
	folder = deep_folder(job, 4000)
	run_backup(job)
	link = os.path.join(folder, 'l' * 89)
	os.symlink('target', link)
	versions = backup(job, (rel_of(job, link), 'create'))
	assert len(versions) == 2 and os.readlink(os.path.join(versions[-1], rel_of(job, link))) == 'target'
	assert not_backed_up(capsys) == {}


def test_on_a_pool_the_longest_branchs_path_counts_in_the_length_of_the_version(job, fake_pool, tmp_path, capsys):
	# review of Task 9, I6 (fails on d37e716: the link is backed up in the first version, where a real mergerfs, which this fake pool is not,
	# refuses its record on the branch with ENAMETOOLONG at every attempt): mergerfs writes <branch>/<the path below the pool's mount
	# point>, so a branch whose path is longer than the pool's mount point leaves its entries that many bytes less room. The rule counts the
	# longest branch's surplus in the first version's walk, in the check and in the replay, each on the pool. Shorter branches are listed
	# before and after it, so a rule that reads the first branch only, or the last, fails
	short = os.path.join(str(tmp_path), 'd')
	branch = fake_pool.add(job.vault, [short, os.path.join(str(tmp_path), 'disks', 'd' * 60), os.path.join(str(tmp_path), 'e')])[1]
	assert len(os.fsencode(branch)) - len(os.fsencode(os.path.realpath(job.vault))) > 50
	assert len(os.fsencode(short)) < len(os.fsencode(os.path.realpath(job.vault)))
	seed_monitor(job, {'a': 'a'})
	folder = deep_folder(job, 4000)
	link = os.path.join(folder, 'l' * 89)
	os.symlink('target', link)
	capsys.readouterr()
	versions = run_backup(job)
	assert len(versions) == 1 and listed(versions[0], job, folder) == [] and not tracked(job, rel_of(job, link))
	assert not_backed_up(capsys) == {link: [LEFT_OUT]}
	counter = header_counter(job.job_vault)
	assert backup(job, (rel_of(job, link), 'create')) == versions
	assert header_counter(job.job_vault) == counter
	assert not_backed_up(capsys) == {link: [LEFT_OUT]}
	write(os.path.join(job.monitor, 'a'), 'a2')
	versions = backup(job, ('a', 'modify'), (rel_of(job, link), 'create'))
	assert len(versions) == 2 and read(os.path.join(versions[-1], 'a')) == 'a2' and listed(versions[-1], job, folder) == []
	assert not_backed_up(capsys) == {link: [LEFT_OUT]}


# ---- cleanup 2 (Task 9's minors, rulings R20 and R21's list)


def test_a_full_comparison_meeting_only_an_entry_left_out_moves_the_matched_time(job):
	# fails on 2c0159d: the left-out entry's key in `reported` was its plain path, as an unreadable file's is, which holds the matched time:
	# an entry that stays in the tree then held it at every full comparison, and widened the next one's extended-attribute window for good
	seed_monitor(job, {'a': 'a'})
	folder = deep_folder(job, 4041)
	run_backup(job, matched_since=1)
	assert matched(job)[1] == 1
	times = os.stat(folder)
	write(os.path.join(folder, 'f'), 'f')
	os.utime(folder, ns=(times.st_atime_ns, times.st_mtime_ns))
	versions = committed_versions(job)
	assert run_backup(job, matched_since=2) == versions
	assert matched(job) == (os.path.basename(versions[-1]), 2)


def test_a_committed_batch_beside_an_entry_left_out_moves_the_matched_time(job):
	# fails on 2c0159d: as above, at the commit
	seed_monitor(job, {'a': 'a'})
	folder = deep_folder(job, 4041)
	run_backup(job, matched_since=1)
	file = os.path.join(folder, 'f')
	write(file, 'f')
	write(os.path.join(job.monitor, 'a'), 'a2')
	versions = backup(job, ('a', 'modify'), (rel_of(job, file), 'create'), matched_since=2)
	assert len(versions) == 2 and matched(job) == (os.path.basename(versions[-1]), 2)


def test_a_move_from_a_source_the_version_never_held_to_a_path_that_fits_has_no_line_for_the_source(job, capsys):
	# fails on 2c0159d (a "this version keeps it" line for the source, which the version never held): f in a folder of 4,000 bytes is left
	# out (its path in the vault is 4,097), then mv f g to a short path: the replay deletes the source (nothing to delete) and copies g
	seed_monitor(job, {'a': 'a'})
	folder = deep_folder(job, 4000)
	versions = run_backup(job)
	source = os.path.join(folder, 'f' * 96)
	write(source, 'f')
	assert backup(job, (rel_of(job, source), 'create')) == versions
	target = os.path.join(job.monitor, 'g')
	os.rename(source, target)
	capsys.readouterr()
	versions = backup(job, ('g', 'move', rel_of(job, source)))
	assert len(versions) == 2 and read(os.path.join(versions[-1], 'g')) == 'f'
	assert not_backed_up(capsys) == {}


def test_a_move_of_an_entry_the_version_holds_past_the_limit_to_a_target_gone_since_makes_no_version(job, monkeypatch, capsys):
	# fails on 2c0159d (a version in which nothing changed): the version keeps the source (its removal by path would fail), the target is
	# a short path removed since the batch was taken, so nothing is copied. The check says so, with the source's line only
	folder, file = held_at_4096_in_v10(job, monkeypatch)
	versions = committed_versions(job)
	target = os.path.join(job.monitor, 'g')
	os.rename(file, target)
	os.remove(target)
	counter = header_counter(job.job_vault)
	capsys.readouterr()
	assert backup(job, ('g', 'move', rel_of(job, file))) == versions
	assert header_counter(job.job_vault) == counter
	assert not_backed_up(capsys) == {file: [KEPT]}
	assert listed(versions[-1], job, folder) == ['f' * 100] and tracked(job, rel_of(job, file))


def test_on_a_pool_the_size_estimate_charges_nothing_for_what_the_pools_surplus_leaves_out(job, fake_pool, tmp_path, monkeypatch):
	# a file whose copy's temporary path fits the limit by the version's own length (4,000 + 55 bytes) and passes it with the longest
	# branch's surplus (more than 50 bytes): the replay leaves it out, so the estimate charges nothing for it. fails when the estimate
	# leaves pool_surplus() out (it would charge the 1 MiB)
	fake_pool.add(job.vault, [os.path.join(str(tmp_path), 'd'), os.path.join(str(tmp_path), 'disks', 'd' * 60), os.path.join(str(tmp_path), 'e')])
	seed_monitor(job, {'a': 'a'})
	holder = deep_folder(job, 4000)
	run_backup(job)
	big = os.path.join(holder, 'f')
	with open(big, 'wb') as f:
		f.write(b'b' * (1 << 20))
	write(os.path.join(job.monitor, 'a'), 'a2')
	block = os.statvfs(job.job_vault).f_frsize
	expected = (rv.vault_charge(os.lstat(os.path.join(job.monitor, 'a')), block), 1)
	estimates = []
	real = rv.get_backup_size_inode
	monkeypatch.setattr(rv, 'get_backup_size_inode', lambda *args, **kwargs: estimates.append(real(*args, **kwargs)) or estimates[-1])
	backup(job, ('a', 'modify'), (rel_of(job, big), 'create'))
	assert estimates == [expected]


def mode_in(version, job, folder, name):
	'''The permission bits of the entry name the version holds in the folder of the monitored folder's place, read through the folder's handle.'''
	fd = os.open(os.path.join(version, rel_of(job, folder)), os.O_RDONLY | os.O_DIRECTORY)
	try:
		return os.stat(name, dir_fd=fd, follow_symlinks=False).st_mode & 0o7777
	finally:
		os.close(fd)


@pytest.mark.parametrize('alone', [True, False], ids=['alone', 'beside_a_change'])
def test_an_attrib_synced_in_place_in_a_folder_at_4041_bytes_is_backed_up(job, capsys, alone):
	# fails before the fix wave's FW5 (the final review's s12): under Only Sync Attributes a file's attrib whose record vouches is synced in
	# place (TreeWriter.file_meta(), no temporary name), and the replay measured it as a copy, by its temporary name: a file renamed into a
	# folder whose vault path is 4,041 bytes (its own path fits; a temporary name there would not) kept its old mode with a false NOT
	# BACKED UP line, and the check dropped a batch of only that attrib (no version). The temporary name is measured only where a copy is
	# written now, in the replay; the check and the records measure an attrib under Only Sync Attributes by its own path
	seed_monitor(job, {'a': 'a', 'x': 'x'})
	folder = deep_folder(job, 4041)
	run_backup(job)
	target = os.path.join(folder, 'r' * 20)
	os.rename(os.path.join(job.monitor, 'x'), target)
	versions = backup(job, (rel_of(job, target), 'move', 'x'))
	assert len(versions) == 2 and read_in(versions[-1], job, folder, 'r' * 20) == 'x' and mode_in(versions[-1], job, folder, 'r' * 20) != 0o600
	os.chmod(target, 0o600)
	entries = [(rel_of(job, target), 'attrib')]
	if not alone:
		write(os.path.join(job.monitor, 'a'), 'a2')
		entries.append(('a', 'modify'))
	capsys.readouterr()
	versions = backup(job, *entries)
	assert not_backed_up(capsys) == {}
	assert len(versions) == 3 and mode_in(versions[-1], job, folder, 'r' * 20) == 0o600 and read_in(versions[-1], job, folder, 'r' * 20) == 'x'


def test_a_move_whose_target_cannot_be_looked_at_gets_its_unreadable_line(job, monkeypatch, capsys):
	# fails before the fix wave's FW6 (the final review's s13 (2)): the check took a move's target it could not look at (an lstat that
	# fails with EIO) for one gone since the batch was taken (os.path.lexists()), and dropped the batch with the source's line alone. An
	# lstat error is no absence: the target gets its UNREADABLE line (it is left out of this version), and the batch still drops, as the
	# replay copies nothing to it. The source is past the limit in V10 (held_at_4096_in_v10()), so the version keeps it
	folder, file = held_at_4096_in_v10(job, monkeypatch)
	versions = committed_versions(job)
	target = os.path.join(job.monitor, 'g')
	os.rename(file, target)
	real_lstat = os.lstat
	def lstat(path, *args, **kwargs):
		if os.fspath(path) == target:
			raise OSError(errno.EIO, os.strerror(errno.EIO), path)
		return real_lstat(path, *args, **kwargs)
	capsys.readouterr()
	manifest = rv.VaultManifest(job.job_vault)
	try:
		with monkeypatch.context() as patch:
			patch.setattr(os, 'lstat', lstat)
			dropped = rv.entries_all_drop_out(OrderedDict([event_entry(job, 'g', 'move', rel_of(job, file))]), job.monitor, versions[-1], job.job_vault, None, job.job_name, set(), manifest, True, vault_names=None)
	finally:
		manifest.close()
	out = capsys.readouterr()
	text = out.out + out.err
	assert dropped is True
	assert not_backed_up_in(text) == {file: [KEPT]}
	unreadable = [line for line in text.splitlines() if f'UNREADABLE: {target}: ' in line]
	assert len(unreadable) == 1 and unreadable[0].endswith('; left out of this version'), text
	assert 'source no longer exists' not in text


def test_a_move_whose_target_cannot_be_looked_at_under_a_folder_the_version_lacks_is_a_change(job, monkeypatch, capsys):
	# fix round 1 of Task 6 (C2): the check's pass 1, as the test above, but the target is in a folder n that the newest version does not hold
	# as a real folder (made after V10, with no row): the replay tries the target's copy, and copy_path()'s untracked_folder_above() copies n
	# whole first, which changes the version. Before, the check took the lstat's failure (EIO) for a copy that leaves the target out, with its
	# UNREADABLE line, and dropped the batch (True) without asking for n, as the open errors of its pass 2 do
	folder, file = held_at_4096_in_v10(job, monkeypatch)
	versions = committed_versions(job)
	os.mkdir(os.path.join(job.monitor, 'n'))
	target = os.path.join(job.monitor, 'n', 'g')
	os.rename(file, target)
	real_lstat = os.lstat
	def lstat(path, *args, **kwargs):
		if os.fspath(path) == target:
			raise OSError(errno.EIO, os.strerror(errno.EIO), path)
		return real_lstat(path, *args, **kwargs)
	capsys.readouterr()
	manifest = rv.VaultManifest(job.job_vault)
	try:
		with monkeypatch.context() as patch:
			patch.setattr(os, 'lstat', lstat)
			dropped = rv.entries_all_drop_out(OrderedDict([event_entry(job, 'n/g', 'move', rel_of(job, file))]), job.monitor, versions[-1], job.job_vault, None, job.job_name, set(), manifest, True, vault_names=None)
	finally:
		manifest.close()
	assert dropped is False


# ---- round 0.55.7 Task 2 (spec section 1, its first part): the rule counts the version after the one written, and each version commit
# records its count (rule_bytes in 0.55.7, rule_count since Q39 (a))


def rule_count(job):
	'''The job vault's recorded rule_count: (the number of the version committed, the bytes the rule counted: the next version's path and a pool's surplus), or None.'''
	manifest = rv.VaultManifest(job.job_vault)
	try:
		return manifest.rule_count()
	finally:
		manifest.close()


def next_folder(version):
	'''The path of the version folder after the one at version, as spelled: the next number, then a timestamp of the same width.'''
	job_vault, name = os.path.split(version)
	return os.path.join(job_vault, f'V{rv.vault_version_number(name) + 1}--{name.partition("--")[2]}')


def nine_versions(job, with_file):
	'''
	V0 to V8, made by changes elsewhere, beside a folder in which a file of a 100-byte name is 4,095 bytes in V0 to V9 and 4,096 in V10
	(its copy's temporary path fits): (the folder, the file's monitored path), the file made before V0 when with_file.
	'''
	seed_monitor(job, {'a': 'a'})
	folder = deep_folder(job, 4095 - 101)
	file = os.path.join(folder, 'f' * 100)
	if with_file:
		write(file, 'kept')
	versions = run_backup(job)
	for number in range(1, 9):
		write(os.path.join(job.monitor, 'a'), f'a{number}')
		versions = backup(job, ('a', 'modify'))
	assert len(versions) == 9 and len(os.fsencode(os.path.join(versions[-1], rel_of(job, file)))) == 4095
	return folder, file


def test_a_file_created_at_4095_bytes_in_v9s_batch_is_left_out(job, capsys, monkeypatch):
	# fails on 0.55.6: V9 backs the file up at 4,095 bytes, which V10 holds at 4,096, past the limit, where every record or read of it by
	# path fails. The rule counts the version after the one written: V9's batch leaves it out, with its line, and commits its other
	# change; V9's commit records V10's path, a byte longer than its own. The size estimate counts the same version (two numbers after V8,
	# the newest committed): it charges the batch's other change and not the 1 MiB file the replay leaves out (fails with one number
	# there, which counts V9, where the file fits)
	folder, file = nine_versions(job, with_file=False)
	with open(file, 'wb') as f:
		f.write(b'f' * (1 << 20))
	write(os.path.join(job.monitor, 'a'), 'a9')
	block = os.statvfs(job.job_vault).f_frsize
	expected = (rv.vault_charge(os.lstat(os.path.join(job.monitor, 'a')), block), 1)
	estimates = []
	real = rv.get_backup_size_inode
	monkeypatch.setattr(rv, 'get_backup_size_inode', lambda *args, **kwargs: estimates.append(real(*args, **kwargs)) or estimates[-1])
	capsys.readouterr()
	versions = backup(job, ('a', 'modify'), (rel_of(job, file), 'create'))
	assert estimates == [expected]
	assert not_backed_up(capsys) == {file: [LEFT_OUT]} and not tracked(job, rel_of(job, file))
	assert len(versions) == 10 and read(os.path.join(versions[-1], 'a')) == 'a9' and listed(versions[-1], job, folder) == []
	assert rule_count(job) == (9, len(os.fsencode(versions[-1])) + 1)


def test_each_version_commit_records_its_number_and_the_next_paths_bytes(job):
	# fails on 0.55.6: the manifest keeps no rule_count. A first version's commit and a later one's record the version's number and the
	# bytes of the next version's path as spelled; a full comparison with nothing changed writes none (no_differences()), so a vault whose
	# key is gone, as an older release leaves it, keeps none until the next commit writes it
	seed_monitor(job, {'a': 'a'})
	versions = run_backup(job)
	assert rule_count(job) == (0, len(os.fsencode(next_folder(versions[0]))))
	write(os.path.join(job.monitor, 'a'), 'a1')
	versions = backup(job, ('a', 'modify'))
	assert len(versions) == 2 and rule_count(job) == (1, len(os.fsencode(next_folder(versions[1]))))
	assert run_backup(job) == versions and rule_count(job) == (1, len(os.fsencode(next_folder(versions[1]))))
	manifest = rv.VaultManifest(job.job_vault)
	try:
		manifest.begin()
		manifest.conn.execute("DELETE FROM meta WHERE key = 'rule_count'")
		manifest.commit()
	finally:
		manifest.close()
	assert run_backup(job) == versions and rule_count(job) is None
	write(os.path.join(job.monitor, 'a'), 'a2')
	versions = backup(job, ('a', 'modify'))
	assert len(versions) == 3 and rule_count(job) == (2, len(os.fsencode(next_folder(versions[2]))))


def test_at_v8_a_lone_delete_of_an_entry_at_4095_bytes_in_v9_commits_v9_without_it(job, capsys):
	# pin: a delete is measured where the version written holds the entry (V9, where 4,095 bytes fit), not one number on, by the check
	# before the hand-over as by the replay's delete: a lone delete makes V9, which lacks the entry, and V8 keeps it. Counting V10 in the
	# check would drop the batch, with a false "this version keeps it" line, and make no version. V9's list names the delete once: the growth scan,
	# due in V9's batch, is told of the deleted files too, or it would leave this one out itself, a second row
	folder, file = nine_versions(job, with_file=True)
	os.remove(file)
	capsys.readouterr()
	versions = backup(job, (rel_of(job, file), 'delete'))
	assert not_backed_up(capsys) == {}
	assert [(row.path, row.event) for row in rv.iter_change_list(change_list_of(versions[-1]))] == [(file, 'delete')]
	assert len(versions) == 10 and listed(versions[-1], job, folder) == [] and not tracked(job, rel_of(job, file))
	assert read_in(versions[-2], job, folder, 'f' * 100) == 'kept'


def test_at_v8_a_move_to_a_name_as_long_takes_its_source_out_of_v9_and_leaves_its_target_out(job, capsys):
	# fails on 0.55.6, where V9 holds the target at 4,095 bytes (4,096 in V10). A move whose two paths are 4,095 bytes in V9 and 4,096 in
	# V10 is not renamed: it is the delete of its source, which V9 can reach, and the copy to its target, which the rule leaves out with
	# its line; V8 keeps the source. The check before the hand-over measures the source's delete as the replay does: counting V10 there
	# would drop the batch with a false "this version keeps it" line for the source, and make no version
	folder, file = nine_versions(job, with_file=True)
	moved = os.path.join(folder, 'g' * 100)
	os.rename(file, moved)
	capsys.readouterr()
	versions = backup(job, (rel_of(job, moved), 'move', rel_of(job, file)))
	assert not_backed_up(capsys) == {moved: [LEFT_OUT]}
	assert len(versions) == 10 and listed(versions[-1], job, folder) == []
	assert not tracked(job, rel_of(job, file)) and not tracked(job, rel_of(job, moved))
	assert read_in(versions[-2], job, folder, 'f' * 100) == 'kept'


# ---- round 0.55.7 Task 3 (spec section 1, the growth scan): what a growth would put past the limit leaves the version written first


def scans(monkeypatch):
	'''What each call of VaultManifest.paths_longer_than(), the growth scan's one query, returned from here on: one list a scan.'''
	calls = []
	real = rv.VaultManifest.paths_longer_than
	def counted(self, min_bytes):
		calls.append(real(self, min_bytes))
		return calls[-1]
	monkeypatch.setattr(rv.VaultManifest, 'paths_longer_than', counted)
	return calls


def bound_lines(monkeypatch):
	'''The paths whose NOT BACKED UP line report_path_too_long() was asked for from inside leave_out_moved(), a folder's move bound, from here on: the bound logs none, the batch's verification (or its own copy) does.'''
	seen = []
	real = rv.report_path_too_long
	def spy(job_name, path, *rest, **options):
		frame = sys._getframe(1)
		while frame is not None:
			if frame.f_code.co_name == 'leave_out_moved':
				seen.append(path)
				break
			frame = frame.f_back
		return real(job_name, path, *rest, **options)
	monkeypatch.setattr(rv, 'report_path_too_long', spy)
	return seen


def spelled_longer(job, extra):
	'''job, its vault reached through a link whose path is extra bytes longer, as a vault moved to a longer path or its Vault Path spelled longer.'''
	link = job.vault + 'x' * extra
	os.symlink(job.vault, link)
	return job._replace(vault=link, job_vault=os.path.join(link, job.job_name))


def long_links_fit(job):
	'''
	Whether the vault's filesystem takes a link whose text is 2,000 bytes: tmpfs, ext4 and f2fs take up to 4,095, XFS refuses 1,024 and more
	(ENAMETOOLONG). TreeWriter.unfold() writes a forward link to each folder it leaves whole in the version before, so a record that walks
	a deep folder reaches the rows under it (and fails on one past the limit) where the link text is refused, and exchanges the folder
	whole where it is not: the outcome of the tests that depend on it differs, and they say so.
	'''
	probe = os.path.join(os.path.dirname(job.vault), 'link_limit_probe')
	try:
		os.symlink('x' * 2000, probe)
	except OSError as error:
		assert error.errno == errno.ENAMETOOLONG
		return False
	os.unlink(probe)
	return True


def inode_in(version, job, folder, name):
	'''The inode number of the entry name the version holds in the folder of the monitored folder's place, through the folder's handle.'''
	fd = os.open(os.path.join(version, rel_of(job, folder)), os.O_RDONLY | os.O_DIRECTORY)
	try:
		return os.stat(name, dir_fd=fd, follow_symlinks=False).st_ino
	finally:
		os.close(fd)


def test_a_file_at_4095_bytes_up_to_v8_leaves_v9_with_its_line_and_v8_keeps_it(job, capsys):
	# fails on 0.55.6 and on 4496f29: V9 keeps the file at 4,095 bytes, which V10 holds at 4,096, past the limit, where a sibling created in
	# its folder fails every backup of the job ( "recording ... failed: File name too long" ). The growth scan of V9's batch, a change
	# elsewhere, leaves it out with its line: V8 keeps it, V9 and V10 hold nothing there, a sibling created, changed and removed in its
	# folder commits each time, and a full comparison meets the file with its line and makes no version
	folder, file = nine_versions(job, with_file=True)
	write(os.path.join(job.monitor, 'a'), 'a9')
	capsys.readouterr()
	versions = backup(job, ('a', 'modify'))
	assert not_backed_up(capsys) == {file: [LEFT_OUT]} and not tracked(job, rel_of(job, file))
	assert len(versions) == 10 and read(os.path.join(versions[-1], 'a')) == 'a9' and listed(versions[-1], job, folder) == []
	assert read_in(versions[-2], job, folder, 'f' * 100) == 'kept'
	# V9's change list names the file deleted, first, as the version left it out (fails on 2eb0edd, whose list has the batch's entries
	# only: the row is None), and history says so
	row = rv.path_changes(rv.list_versions(job.job_vault)[-1].change_list, file).row
	assert row is not None and row.event == 'delete'
	assert [(row.version.number, row.event) for row in rv.file_history(job.job_vault, rv.list_versions(job.job_vault), job.monitor, rel_of(job, file))][0] == (9, 'delete')
	sibling = os.path.join(folder, 's')
	write(sibling, 's1')
	versions = backup(job, (rel_of(job, sibling), 'create'))
	assert len(versions) == 11 and listed(versions[-1], job, folder) == ['s'] and read_in(versions[-1], job, folder, 's') == 's1'
	write(sibling, 's2')
	versions = backup(job, (rel_of(job, sibling), 'modify'))
	assert len(versions) == 12 and read_in(versions[-1], job, folder, 's') == 's2'
	os.remove(sibling)
	versions = backup(job, (rel_of(job, sibling), 'delete'))
	assert len(versions) == 13 and listed(versions[-1], job, folder) == []
	assert listed(versions[9], job, folder) == [] and listed(versions[10], job, folder) == ['s']
	assert not_backed_up(capsys) == {}
	assert run_backup(job) == versions
	assert not_backed_up(capsys) == {file: [LEFT_OUT]}
	assert read_in(versions[8], job, folder, 'f' * 100) == 'kept'


def test_a_row_under_a_paused_inner_mount_is_left_out_at_a_growth_with_its_line(job, monkeypatch, capsys):
	# fails on c02712e (the final fix wave's FW4 kept the row, with no line, so V10 held the file at 4,096 bytes, past the limit) and on
	# 8746d84 (left out with no line, as the look at its place, under the bare mount point, finds nothing): the deep folder's top folder is
	# an inner disk's mount point (the mount table stood in for), and the file under it is 4,095 bytes in V0 to V9 and 4,096 in V10. The
	# disk is unmounted before V9's batch, its folder left empty: paused. The growth scan of V9's batch (a change elsewhere) leaves the file
	# out as the length rule leaves any row out, with its NOT BACKED UP line whatever that look says: V9 lacks it and names it deleted, its
	# row is dropped, V8 keeps it, and V10, the next version, holds nothing there, so nothing past the limit (spec section 1)
	from tests.test_inner_mounts import _fake_mounts
	from tests.test_restore_lock import _logged_lines
	top = 'd' * 200
	_fake_mounts(monkeypatch, job, [top + '/'])
	folder, file = nine_versions(job, with_file=True)
	for name in os.listdir(os.path.join(job.monitor, top)):
		shutil.rmtree(os.path.join(job.monitor, top, name))
	_fake_mounts(monkeypatch, job, [])
	write(os.path.join(job.monitor, 'a'), 'a9')
	capsys.readouterr()
	lines = _logged_lines(monkeypatch)
	versions = backup(job, ('a', 'modify'))
	assert f'Inner mounts not mounted, keeping their last backed-up contents: {top}/' in lines
	assert not_backed_up(capsys) == {file: [LEFT_OUT]} and not tracked(job, rel_of(job, file))
	assert len(versions) == 10 and read(os.path.join(versions[-1], 'a')) == 'a9' and listed(versions[-1], job, folder) == []
	assert read_in(versions[-2], job, folder, 'f' * 100) == 'kept'
	row = rv.path_changes(rv.list_versions(job.job_vault)[-1].change_list, file).row
	assert row is not None and row.event == 'delete'
	write(os.path.join(job.monitor, 'a'), 'a10')
	versions = backup(job, ('a', 'modify'))
	assert len(versions) == 11 and read(os.path.join(versions[-1], 'a')) == 'a10' and listed(versions[-1], job, folder) == []
	assert not_backed_up(capsys) == {}


@pytest.mark.parametrize('error, line', [(errno.EIO, True), (errno.ENOENT, False), (errno.ENOTDIR, False)])
def test_the_scans_look_at_a_left_out_row_logs_its_line_unless_the_tree_holds_nothing_there(job, monkeypatch, capsys, error, line):
	# fails with `except OSError: continue` in the place of the strict look ( growth_scan() ), at EIO: a look that cannot tell is no proof
	# that nothing is there, so the row the scan leaves out has its line, as one the tree holds does; only ENOENT and ENOTDIR ( the
	# batch moved or deleted it, or a folder above it is now a file ) mean nothing is there, and log none. Either way the file is left out
	# of V9 and V8 keeps it. The look is the monitored path's lstat, stood in for by one that raises error on that one path. The ENOENT and
	# ENOTDIR cases pin the rule that no line is logged where nothing is there: they pass under `except OSError: continue` too, which
	# logs none for any error; only the EIO case fails there
	folder, file = nine_versions(job, with_file=True)
	real_lstat = os.lstat
	def looking(path, *args, **options):
		if os.fspath(path) == file:
			raise OSError(error, os.strerror(error), file)
		return real_lstat(path, *args, **options)
	monkeypatch.setattr(os, 'lstat', looking)
	write(os.path.join(job.monitor, 'a'), 'a9')
	capsys.readouterr()
	versions = backup(job, ('a', 'modify'))
	assert not_backed_up(capsys) == ({file: [LEFT_OUT]} if line else {})
	assert len(versions) == 10 and listed(versions[-1], job, folder) == [] and not tracked(job, rel_of(job, file))
	assert read_in(versions[-2], job, folder, 'f' * 100) == 'kept'


def test_a_vault_with_no_recorded_count_runs_the_scan_once(job, monkeypatch):
	# fails on 4496f29 (no scan): a vault an older release wrote has no rule_count, so the first batch that replays scans; a full comparison
	# that finds nothing to back up replays nothing and scans nothing, and once a commit has written the key the next batch compares two
	# numbers
	seed_monitor(job, {'a': 'a'})
	run_backup(job)
	write(os.path.join(job.monitor, 'a'), 'a1')
	versions = backup(job, ('a', 'modify'))
	drop_rule_count(job)
	calls = scans(monkeypatch)
	assert run_backup(job) == versions and calls == []
	write(os.path.join(job.monitor, 'a'), 'a2')
	versions = backup(job, ('a', 'modify'))
	assert len(versions) == 3 and len(calls) == 1 and rule_count(job) == (2, len(os.fsencode(next_folder(versions[-1]))))
	write(os.path.join(job.monitor, 'a'), 'a3')
	versions = backup(job, ('a', 'modify'))
	assert len(versions) == 4 and len(calls) == 1


def test_a_rule_count_naming_an_older_version_runs_the_scan_once(job, monkeypatch):
	# fails on 4496f29 (no scan): an older release that committed since leaves rule_count naming the version before the one it committed
	# (a downgrade, then the upgrade again), so the next batch cannot tell what that commit counted, and scans, once
	seed_monitor(job, {'a': 'a'})
	run_backup(job)
	write(os.path.join(job.monitor, 'a'), 'a1')
	versions = backup(job, ('a', 'modify'))
	recorded = rule_count(job)
	write(os.path.join(job.monitor, 'a'), 'a2')
	versions = backup(job, ('a', 'modify'))
	assert len(versions) == 3 and rule_count(job) == (2, recorded[1])
	manifest = rv.VaultManifest(job.job_vault)
	try:
		manifest.begin()
		manifest.set_rule_count(*recorded)
		manifest.commit()
	finally:
		manifest.close()
	calls = scans(monkeypatch)
	write(os.path.join(job.monitor, 'a'), 'a3')
	versions = backup(job, ('a', 'modify'))
	assert len(versions) == 4 and len(calls) == 1 and rule_count(job) == (3, recorded[1])
	write(os.path.join(job.monitor, 'a'), 'a4')
	versions = backup(job, ('a', 'modify'))
	assert len(versions) == 5 and len(calls) == 1


def test_held_at_4096_the_scan_names_the_entry_and_leaves_its_folder_whole(job, monkeypatch, capsys):
	# fails on 4496f29 (no scan, no line): V10, as 0.55.6 made it, holds the file at 4,096 bytes, past the limit in the version written,
	# where its record or its removal by path would fail. The scan of the first batch that replays (a change elsewhere) names it with its
	# own line and leaves it and its folder as they are; the batch after it scans nothing and logs nothing
	folder, file = held_at_4096_in_v10(job, monkeypatch)
	calls = scans(monkeypatch)
	write(os.path.join(job.monitor, 'a'), 'a11')
	capsys.readouterr()
	versions = backup(job, ('a', 'modify'))
	assert len(calls) == 1 and rel_of(job, file) in calls[0]
	assert not_backed_up(capsys) == {file: [PAST]}
	assert len(versions) == 12 and read(os.path.join(versions[-1], 'a')) == 'a11'
	assert listed(versions[-1], job, folder) == ['f' * 100] and read_in(versions[-1], job, folder, 'f' * 100) == 'kept' and tracked(job, rel_of(job, file))
	write(os.path.join(job.monitor, 'a'), 'a12')
	versions = backup(job, ('a', 'modify'))
	assert len(versions) == 13 and len(calls) == 1 and not_backed_up(capsys) == {}


def joined(job, fake_pool, tmp_path, extra=40, room=0, names=('f' * 100,)):
	'''
	A pool of two disks, and V0 and V1 holding a file of each of names in a folder where its path on those disks is room bytes under the limit
	(V1 made by a change elsewhere); then a disk whose path is extra bytes longer than theirs joins the pool, last: (the folder, the first
	file, the new disk's real path, the bytes by which that disk's path is longer than the vault's real path). The stand-in pool holds every
	entry at the path the vault names, so a look through the pool reaches it whatever the disks' lengths: it shows what the daemon decides, not
	where mergerfs puts a write (on a real pool a write can then put an older version's link to the file on the longer disk, where no path
	reaches it: the VM probe of 2026-12-05, 7 of 9 placements)
	'''
	branches = fake_pool.add(job.vault, ['a', 'b'])
	surplus = max(len(os.fsencode(branch)) for branch in branches) - len(os.fsencode(os.path.realpath(job.vault)))
	assert surplus > 0
	seed_monitor(job, {'a': 'a'})
	folder = deep_folder(job, 4095 - surplus - 101 - room)
	for name in names:
		write(os.path.join(folder, name), 'kept')
	run_backup(job)
	write(os.path.join(job.monitor, 'a'), 'a1')
	versions = backup(job, ('a', 'modify'))
	assert len(versions) == 2 and listed(versions[-1], job, folder) == sorted(names)
	longest = max(branches, key=lambda branch: len(os.fsencode(branch)))
	mnt = os.path.join(str(tmp_path), 'mnt', '')
	disk = fake_pool.add_mount(mnt + 'l' * (len(os.fsencode(longest)) + extra - len(os.fsencode(mnt))))
	assert len(os.fsencode(disk)) == len(os.fsencode(longest)) + extra
	fake_pool.pools[os.path.realpath(job.vault)].append(disk)
	fake_pool.write()
	return folder, os.path.join(folder, names[0]), disk, len(os.fsencode(disk)) - len(os.fsencode(os.path.realpath(job.vault)))


def vault_state(job):
	'''
	Each entry under the job vault but its database's files: its rel, kind, link text and mtime. A batch that writes nothing leaves it as it was.
	A folder the walk cannot list raises its error, so a failed listing never reads as no change.
	'''
	def raise_it(error):
		raise error
	state = {}
	for root, folders, files in os.walk(job.job_vault, onerror=raise_it):
		for name in folders + files:
			path = os.path.join(root, name)
			rel = os.path.relpath(path, job.job_vault)
			if rel.startswith(rv.MANIFEST_FILE_NAME):
				continue
			st = os.lstat(path)
			state[rel] = (stat.S_IFMT(st.st_mode), os.readlink(path) if stat.S_ISLNK(st.st_mode) else None, st.st_mtime_ns)
	return state


def wrote_nothing(job, before, versions, folder, names=('f' * 100,)):
	'''Whether the vault is as vault_state() had it in before (no prune, no hand-over, no record), its committed versions still versions, and each of them reads each file of names.'''
	return (vault_state(job) == before and committed_versions(job) == versions
		and all(read_in(version, job, folder, name) == 'kept' for version in versions for name in names))


def the_way_out(job, fake_pool, disk):
	'''The longer disk out of the pool's list and the pool mounted again: to the length rule the same as that disk mounted at a path no longer than the others.'''
	fake_pool.leave(job.vault, disk)
	fake_pool.mount(job.vault)


def test_on_a_pool_a_longer_branch_added_between_batches_runs_the_scan_and_fails_each_attempt_before_any_record(job, fake_pool, tmp_path, monkeypatch, capsys):
	# fails on 6b877be (its stop came after the hand-over: it named the tree it had handed over to V2's name, and left it for the next attempt to
	# roll forward); on 3c95127 (no scan: the batch commits, and on a real pool its write can put V1's link to the files on the longer disk, out
	# of reach). The pool's surplus is in the scan's trigger (Q39 (a), 2026-12-05). A disk whose path is 40 bytes longer than the pool's two
	# joins it, which puts two files past the limit on that disk while the shorter disks hold them: the next batch, a change elsewhere, scans
	# once and stops before it writes anything (the vault as it was, no prune, no hand-over), with a line naming the count, the newest version,
	# the first file, the disk and the bytes to take off (40 past, and one for the next digit), in the form the alerts match. The next attempt,
	# the start's full comparison, scans and stops the same way. With the disk out of the pool it commits and every version reads both files
	from tests.test_jobs import _firewatcher_matches
	names = ('f' * 100, 'g' * 100)
	folder, file, disk, longer = joined(job, fake_pool, tmp_path, names=names)
	versions = committed_versions(job)
	before = vault_state(job)
	calls = scans(monkeypatch)
	write(os.path.join(job.monitor, 'a'), 'a2')
	capsys.readouterr()
	with pytest.raises(rv.JobFailure) as failure:
		backup(job, ('a', 'modify'))
	assert str(failure.value) == (f"2 entries of {versions[-1]} are within Linux's path limit (4,095 bytes) on the pool disk that holds them but past it on "
		f"the pool's longest disk ({disk}), where a write of this backup could put them out of reach; the first is {file}. No backup is made until that "
		"disk is mounted at a path at least 41 bytes shorter, or the vault's path below the pool's mount point is that much shorter")
	assert _firewatcher_matches(rv.job_log(job.job_name, f'FAILED: {failure.value.reason}; retrying in 60s'))
	assert len(calls) == 1 and not_backed_up(capsys) == {}
	assert wrote_nothing(job, before, versions, folder, names)
	with pytest.raises(rv.JobFailure) as again:
		run_backup(job)
	assert str(again.value) == str(failure.value) and len(calls) == 2
	assert wrote_nothing(job, before, versions, folder, names)
	the_way_out(job, fake_pool, disk)
	capsys.readouterr()
	versions = run_backup(job)
	assert len(versions) == 3 and not_backed_up(capsys) == {} and read(os.path.join(versions[-1], 'a')) == 'a2'
	assert all(read_in(version, job, folder, name) == 'kept' for version in versions for name in names)


def test_on_a_pool_two_disks_tied_for_the_longest_are_both_named_and_the_stop_lasts_while_either_is_in(job, fake_pool, tmp_path, capsys):
	# fails on 6de4819 (the line named max()'s first disk alone, so an operator who mounted it shorter met the twin at the next attempt, one
	# retry cycle a disk on a pool of disks of one length): two disks as long as each other, 40 bytes longer than the pool's two, join it.
	# The next batch stops before it writes, naming both, each to be mounted 41 bytes shorter; with one out of the pool the next attempt
	# stops the same way, naming the other in the one-disk form; with both out it commits and every version reads the file
	from tests.test_jobs import _firewatcher_matches
	folder, file, disk, longer = joined(job, fake_pool, tmp_path)
	mnt = os.path.join(str(tmp_path), 'mnt', '')
	twin = fake_pool.add_mount(mnt + 'm' * (len(os.fsencode(disk)) - len(os.fsencode(mnt))))
	assert len(os.fsencode(twin)) == len(os.fsencode(disk))
	fake_pool.pools[os.path.realpath(job.vault)].append(twin)
	fake_pool.write()
	versions = committed_versions(job)
	before = vault_state(job)
	write(os.path.join(job.monitor, 'a'), 'a2')
	capsys.readouterr()
	with pytest.raises(rv.JobFailure) as failure:
		backup(job, ('a', 'modify'))
	assert str(failure.value) == (f"1 entry of {versions[-1]} is within Linux's path limit (4,095 bytes) on the pool disk that holds it but past it on the "
		f"pool's longest disks ({disk}, {twin}), where a write of this backup could put it out of reach; the entry is {file}. No backup is made until each "
		"of those disks is mounted at a path at least 41 bytes shorter, or the vault's path below the pool's mount point is that much shorter")
	assert _firewatcher_matches(rv.job_log(job.job_name, f'FAILED: {failure.value.reason}; retrying in 60s'))
	assert not_backed_up(capsys) == {} and wrote_nothing(job, before, versions, folder)
	the_way_out(job, fake_pool, disk)
	with pytest.raises(rv.JobFailure) as again:
		run_backup(job)
	assert str(again.value) == (f"1 entry of {versions[-1]} is within Linux's path limit (4,095 bytes) on the pool disk that holds it but past it on the "
		f"pool's longest disk ({twin}), where a write of this backup could put it out of reach; the entry is {file}. No backup is made until that disk is "
		"mounted at a path at least 41 bytes shorter, or the vault's path below the pool's mount point is that much shorter")
	assert wrote_nothing(job, before, versions, folder)
	the_way_out(job, fake_pool, twin)
	capsys.readouterr()
	versions = run_backup(job)
	assert len(versions) == 3 and not_backed_up(capsys) == {} and read(os.path.join(versions[-1], 'a')) == 'a2'
	assert all(read_in(version, job, folder, 'f' * 100) == 'kept' for version in versions)


def test_on_a_pool_a_folder_renamed_longer_after_a_longer_disk_joined_fails_at_the_scan_before_its_bound(job, fake_pool, tmp_path, monkeypatch, capsys):
	# fails on 6b877be (the stop named the tree it had handed over to V2's name); on 3c95127 (no scan: the rename's bound leaves the file out
	# and the batch commits, writing V1's folder on a real pool wherever mergerfs puts it): a folder whose file a longer disk's join put past
	# the limit on that disk, while the shorter ones hold it, renamed one byte longer. The batch stops before it writes anything (Q39 (a)),
	# before the bound, naming the file at its place in V1; the vault is as it was. With the disk out of the pool the same batch commits the
	# rename: the file, 4,096 bytes at its new place on the pool's disks, is left out there, with its line, and the version before keeps it at
	# its old place
	folder, file, disk, longer = joined(job, fake_pool, tmp_path)
	versions = committed_versions(job)
	before = vault_state(job)
	target = folder + 'x'
	os.rename(folder, target)
	capsys.readouterr()
	from_bound = bound_lines(monkeypatch)
	with pytest.raises(rv.JobFailure) as failure:
		as_daemon(job, (target + '/', folder))
	assert str(failure.value) == (f"1 entry of {versions[-1]} is within Linux's path limit (4,095 bytes) on the pool disk that holds it but past it on the "
		f"pool's longest disk ({disk}), where a write of this backup could put it out of reach; the entry is {file}. No backup is made until that disk is "
		"mounted at a path at least 41 bytes shorter, or the vault's path below the pool's mount point is that much shorter")
	assert from_bound == [] and not_backed_up(capsys) == {}
	assert wrote_nothing(job, before, versions, folder)
	the_way_out(job, fake_pool, disk)
	capsys.readouterr()
	versions = as_daemon(job, (target + '/', folder))
	assert from_bound == [] and not_backed_up(capsys) == {os.path.join(target, 'f' * 100): [LEFT_OUT]}
	assert len(versions) == 3 and listed(versions[-1], job, target) == [] and read_in(versions[-2], job, folder, 'f' * 100) == 'kept'
	assert not os.path.lexists(os.path.join(versions[-1], rel_of(job, folder)))
	assert not tracked(job, rel_of(job, file)) and not tracked(job, rel_of(job, os.path.join(target, 'f' * 100)))


@pytest.mark.parametrize('change', ['sibling', 'folder_deleted', 'entry_deleted', 'entry_deleted_with_a_change'])
def test_on_a_pool_after_a_longer_disk_joined_a_change_in_the_files_folder_fails_before_any_record_until_the_disk_is_out(job, fake_pool, tmp_path, capsys, change):
	# fails on 6b877be (the stop came after the hand-over, which wrote a folder of links at V1's name and moved its tree to V2's); on 3c95127
	# (no scan: the sibling's and the delete's batches commit, a record of each unfolding V1's folders, which a real pool can put on the longer
	# disk, out of reach): after the join, a sibling made beside the file, its folder deleted, the file's own delete alone (which drops out
	# before the stop, as before: the version keeps it, so nothing is written) and then a change elsewhere, or the file's delete and a change
	# elsewhere in one batch (a pin of 88de213's stop: beside the change the delete does not drop out, and the check, which takes no deletes,
	# looks at the file all the same), each stop the batch before it writes anything, whatever the batch deletes (a delete's record is a write
	# too); the next attempt stops the same way; with the disk out of the pool it commits, the versions before read the file, and the newest
	# holds it unless the batch deleted it
	folder, file, disk, longer = joined(job, fake_pool, tmp_path)
	versions = committed_versions(job)
	capsys.readouterr()
	if change == 'entry_deleted':
		os.remove(file)
		assert as_daemon(job, (file, None)) == versions and not_backed_up(capsys) == {file: [KEPT]}
	before = vault_state(job)
	with pytest.raises(rv.JobFailure) as failure:
		if change == 'sibling':
			write(os.path.join(folder, 's'), 's1')
			backup(job, (rel_of(job, os.path.join(folder, 's')), 'create'))
		elif change == 'folder_deleted':
			shutil.rmtree(folder)
			as_daemon(job, (folder + '/', None))
		elif change == 'entry_deleted':
			write(os.path.join(job.monitor, 'a'), 'a2')
			backup(job, ('a', 'modify'))
		else:
			os.remove(file)
			write(os.path.join(job.monitor, 'a'), 'a2')
			backup(job, (rel_of(job, file), 'delete'), ('a', 'modify'))
	assert 'No backup is made until that disk is mounted at a path at least 41 bytes shorter' in str(failure.value) and file in str(failure.value)
	assert not_backed_up(capsys) == {} and wrote_nothing(job, before, versions, folder)
	with pytest.raises(rv.JobFailure) as again:
		run_backup(job)
	assert str(again.value) == str(failure.value) and wrote_nothing(job, before, versions, folder)
	the_way_out(job, fake_pool, disk)
	capsys.readouterr()
	after = run_backup(job)
	assert len(after) == 3 and not_backed_up(capsys) == {}
	assert [read_in(version, job, folder, 'f' * 100) for version in after[:2]] == ['kept', 'kept']
	if change == 'sibling':
		assert read_in(after[2], job, folder, 'f' * 100) == 'kept' and read_in(after[2], job, folder, 's') == 's1'
	else:
		assert not os.path.lexists(os.path.join(after[2], rel_of(job, file)))


def test_on_a_pool_a_longer_disk_that_puts_no_row_past_the_limit_runs_the_scan_once_and_commits(job, fake_pool, tmp_path, monkeypatch, capsys):
	# fails on 3c95127 (no scan): a disk 40 bytes longer joins beside a file 41 bytes under the limit on the pool's disks, so it fits that disk
	# too: the next batch scans once, finds nothing past, commits and records the count with the new disk's surplus, and the batch after it
	# compares two numbers
	folder, file, disk, longer = joined(job, fake_pool, tmp_path, extra=40, room=41)
	calls = scans(monkeypatch)
	write(os.path.join(folder, 's'), 's1')
	capsys.readouterr()
	versions = backup(job, (rel_of(job, os.path.join(folder, 's')), 'create'))
	assert len(calls) == 1 and not_backed_up(capsys) == {} and len(versions) == 3
	assert rule_count(job) == (2, len(os.fsencode(next_folder(versions[-1]))) + longer)
	write(os.path.join(folder, 's'), 's2')
	versions = backup(job, (rel_of(job, os.path.join(folder, 's')), 'modify'))
	assert len(calls) == 1 and len(versions) == 4 and listed(versions[-1], job, folder) == ['f' * 100, 's']


def test_on_a_pool_a_disk_as_long_as_the_others_joining_runs_no_scan(job, fake_pool, tmp_path, monkeypatch, capsys):
	# pin (3c95127 runs no scan either: its trigger leaves the surplus out): a disk whose path is as long as the pool's longest joins beside a file
	# at the limit on the pool's disks: the rule's count does not change, so the next batch compares two numbers, scans nothing and commits
	folder, file, disk, longer = joined(job, fake_pool, tmp_path, extra=0)
	calls = scans(monkeypatch)
	write(os.path.join(folder, 's'), 's1')
	versions = backup(job, (rel_of(job, os.path.join(folder, 's')), 'create'))
	assert calls == [] and len(versions) == 3 and not_backed_up(capsys) == {}


@pytest.mark.parametrize('error', [errno.EIO, errno.ENOENT, errno.ENAMETOOLONG])
def test_the_scans_look_at_a_row_past_the_limit_on_a_pools_longest_disk(job, fake_pool, tmp_path, monkeypatch, capsys, error):
	# fails on 6b877be (its look was at the version written, after the hand-over, so the look here, at V1's tree, never met the error and the
	# batch stopped); on 3c95127 (no scan: the batch commits with no line): the check looks once at each row past the limit at the version
	# written, counted on the pool's longest disk, at its place in the newest version's tree, before the hand-over. An absence (ENOENT) or a
	# path the kernel refuses (ENAMETOOLONG) is no path reaching it: the row is named and kept, as an entry already past is off a pool, and
	# the batch commits. Any other error is a failed look, never "not reached": it fails the attempt with the look's line (spec 7), with
	# nothing written
	folder, file, disk, longer = joined(job, fake_pool, tmp_path)
	versions = committed_versions(job)
	before = vault_state(job)
	rel = rel_of(job, file)
	looks = []
	real_look = rv.look_in_version
	def looking(call, path):
		# at the row's place in V1, the newest version's tree before the hand-over, the look's call meets the error, which look_in_version()
		# maps as it maps any
		if path == os.path.join(versions[-1], rel):
			looks.append(path)
			def call(path):
				raise OSError(error, os.strerror(error), path)
		return real_look(call, path)
	monkeypatch.setattr(rv, 'look_in_version', looking)
	write(os.path.join(job.monitor, 'a'), 'a2')
	capsys.readouterr()
	if error == errno.EIO:
		with pytest.raises(rv.VersionLookError) as failure:
			backup(job, ('a', 'modify'))
		assert str(failure.value).startswith('cannot look at ') and 'Input/output error' in str(failure.value) and rel in str(failure.value)
		assert looks == [os.path.join(versions[-1], rel)] and wrote_nothing(job, before, versions, folder)
		return
	versions = backup(job, ('a', 'modify'))
	assert looks == [os.path.join(versions[-2], rel)] and not_backed_up(capsys) == {file: [PAST]}
	assert len(versions) == 3 and read(os.path.join(versions[-1], 'a')) == 'a2' and tracked(job, rel)


def test_at_a_digit_a_row_past_the_limit_as_the_version_written_spells_it_is_named_and_not_looked_at(job, monkeypatch, capsys):
	# pin (6b877be looked at the version written, after the hand-over, where the kernel refuses the path, so it named the file too): the check
	# looks before the hand-over, at the newest version's tree, which spells a row a byte shorter at a digit. Off a pool, a vault 0.55.6 wrote
	# (no count recorded) with V9 holding a file at 4,095 bytes, 4,096 in V10: the batch writing V10, a change elsewhere, scans; the file is past
	# the limit as V10 spells it, where no path reaches it, so it is not looked at, and is named (PAST) and kept, and the batch commits. A look
	# at V9's tree would reach it and stop the job's backups for good, off a pool, where no disk can be mounted shorter
	with monkeypatch.context() as patch:
		as_0556(patch)
		seed_monitor(job, {'a': 'a'})
		folder = deep_folder(job, 4095 - 101)
		file = os.path.join(folder, 'f' * 100)
		write(file, 'kept')
		versions = run_backup(job)
		for number in range(1, 10):
			write(os.path.join(job.monitor, 'a'), f'a{number}')
			versions = backup(job, ('a', 'modify'))
	assert len(versions) == 10 and len(os.fsencode(os.path.join(versions[-1], rel_of(job, file)))) == 4095
	drop_rule_count(job)
	# from V10 on the version view oracle is set aside: it reads each version by path, and V10 holds an entry no path names
	monkeypatch.setattr(rv, 'do_backup', view_truth._wrapped or rv.do_backup)
	looks = []
	real_look = rv.look_in_version
	monkeypatch.setattr(rv, 'look_in_version', lambda call, path: (looks.append(path), real_look(call, path))[1])
	calls = scans(monkeypatch)
	write(os.path.join(job.monitor, 'a'), 'a10')
	capsys.readouterr()
	versions = backup(job, ('a', 'modify'))
	assert len(calls) == 1 and not_backed_up(capsys) == {file: [PAST]} and os.path.join(versions[-2], rel_of(job, file)) not in looks
	assert len(versions) == 11 and read(os.path.join(versions[-1], 'a')) == 'a10'
	assert listed(versions[-1], job, folder) == ['f' * 100] and read_in(versions[-1], job, folder, 'f' * 100) == 'kept'


def pruned_paths(monkeypatch):
	'''The oldest version's path at each call of prune_oldest() from here on (the size, inode and Keep N prunes of a backup).'''
	pruned = []
	real_prune = rv.prune_oldest
	monkeypatch.setattr(rv, 'prune_oldest', lambda vault_info_dict, *args, **options: (pruned.append(next(iter(vault_info_dict.values())).path), real_prune(vault_info_dict, *args, **options))[1])
	return pruned


def test_on_a_pool_failed_attempts_in_a_row_under_keep_n_prune_nothing_hand_over_nothing_and_keep_every_version_whole(job, fake_pool, tmp_path, monkeypatch, capsys):
	# fails on 6b877be (its stop came after the prune and the hand-over: the first failing attempt removed V0, the one Keep N makes room for
	# the version it would commit, and handed V1's tree over to V2's name); on 3c95127 (the first batch commits, DID NOT RAISE). The check
	# comes before the prunes and the hand-over, and stops every attempt until the disk's path is short enough (60 s doubling to an hour):
	# under Keep 2, four failing attempts in a row prune nothing and hand nothing over, the vault's folders and versions exactly as before the
	# first, each version reading whole; each retry is the start's full comparison, as no tree is left. With the disk out of the pool the job
	# goes on, its commit removing V0 then, as any commit under Keep 2 does
	folder, file, disk, longer = joined(job, fake_pool, tmp_path)
	versions = committed_versions(job)
	before = vault_state(job)
	pruned = pruned_paths(monkeypatch)
	write(os.path.join(job.monitor, 'a'), 'a2')
	with pytest.raises(rv.JobFailure) as failure:
		backup(job, ('a', 'modify'), keep_n_versions=2)
	assert pruned == [] and wrote_nothing(job, before, versions, folder)
	assert str(failure.value).startswith(f'1 entry of {versions[-1]} is ') and 'No backup is made until' in str(failure.value)
	for attempt in range(2, 5):
		with pytest.raises(rv.JobFailure) as again:
			run_backup(job, keep_n_versions=2)
		assert str(again.value) == str(failure.value), attempt
		assert pruned == [] and wrote_nothing(job, before, versions, folder), attempt
		assert [read(os.path.join(version, 'a')) for version in versions] == ['a', 'a1'], attempt
	the_way_out(job, fake_pool, disk)
	after = run_backup(job, keep_n_versions=2)
	assert pruned == versions[:1] and len(after) == 2 and after[0] == versions[1]
	assert [read(os.path.join(version, 'a')) for version in after] == ['a1', 'a2'] and [read_in(version, job, folder, 'f' * 100) for version in after] == ['kept', 'kept']


def test_on_a_pool_failed_attempts_in_a_row_under_a_size_limit_prune_nothing_however_the_tree_grows(job, fake_pool, tmp_path, monkeypatch, capsys):
	# fails on 6b877be (its stop came after the prunes, and each retry, the roll-forward of the tree the first attempt handed over, estimated
	# what the tree had grown by since: the first attempt pruned nothing, the second, after 1 MiB more in the tree, removed V0): under a size
	# limit with room for the batch's change and not for 1 MiB more, the check stops every attempt before the prunes, so none removes anything
	# however much the tree grows meanwhile, and the vault stays as it was
	folder, file, disk, longer = joined(job, fake_pool, tmp_path)
	versions = committed_versions(job)
	before = vault_state(job)
	limit = str(rv.get_vault_info(job.job_vault).vault_size + (1 << 19))
	pruned = pruned_paths(monkeypatch)
	write(os.path.join(job.monitor, 'a'), 'a2')
	with pytest.raises(rv.JobFailure) as failure:
		backup(job, ('a', 'modify'), backup_size_limit=limit)
	assert 'No backup is made until' in str(failure.value) and pruned == []
	with open(os.path.join(job.monitor, 'big'), 'wb') as f:
		f.write(b'b' * (1 << 20))
	for attempt in range(2, 4):
		with pytest.raises(rv.JobFailure) as again:
			run_backup(job, backup_size_limit=limit)
		assert str(again.value) == str(failure.value) and pruned == [], attempt
	assert wrote_nothing(job, before, versions, folder)


def raw_meta(job, key):
	'''The vault database's meta value at key as it is stored, as an older release reads it, or None.'''
	manifest = rv.VaultManifest(job.job_vault)
	try:
		row = manifest.conn.execute('SELECT value FROM meta WHERE key = ?', (key,)).fetchone()
		return None if row is None else row[0]
	finally:
		manifest.close()


@pytest.mark.parametrize('pooled', [False, True])
def test_a_vault_0557_wrote_runs_the_scan_once_and_keeps_its_rule_bytes_as_0557_reads_it(job, request, monkeypatch, pooled):
	# fails on 6b877be (it reads 0.55.7's rule_bytes as its own count: off a pool the same number, so no scan, and on a pool it writes its count
	# with the surplus over 0.55.7's; it has no rule_count). This release records the count with the pool's surplus under a key of its own,
	# rule_count (Q39 (a)), and neither reads, writes nor removes 0.55.7's rule_bytes, the next version's path as spelled. A vault as 0.55.7 left
	# it (rule_bytes alone) has no count here: the first batch that replays scans once, on a pool or off one, and its commit records rule_count;
	# the next batch compares two numbers. rule_bytes stays as 0.55.7 wrote it, so a downgraded 0.55.7 finds it naming V0, the version it last
	# committed, not the one before the version it writes, and scans once, by its own rule
	surplus = 0
	if pooled:
		branches = request.getfixturevalue('fake_pool').add(job.vault, ['a', 'b'])
		surplus = max(len(os.fsencode(branch)) for branch in branches) - len(os.fsencode(os.path.realpath(job.vault)))
		assert surplus > 0
	seed_monitor(job, {'a': 'a'})
	versions = run_backup(job)
	assert rule_count(job) == (0, len(os.fsencode(next_folder(versions[0]))) + surplus) and raw_meta(job, 'rule_bytes') is None
	as_0557 = json.dumps([0, len(os.fsencode(next_folder(versions[0])))])
	manifest = rv.VaultManifest(job.job_vault)
	try:
		manifest.begin()
		manifest.conn.execute("DELETE FROM meta WHERE key = 'rule_count'")
		manifest.conn.execute("INSERT INTO meta VALUES ('rule_bytes', ?)", (as_0557,))
		manifest.commit()
	finally:
		manifest.close()
	calls = scans(monkeypatch)
	write(os.path.join(job.monitor, 'a'), 'a1')
	versions = backup(job, ('a', 'modify'))
	assert len(versions) == 2 and len(calls) == 1 and rule_count(job) == (1, len(os.fsencode(next_folder(versions[1]))) + surplus)
	assert raw_meta(job, 'rule_bytes') == as_0557
	write(os.path.join(job.monitor, 'a'), 'a2')
	versions = backup(job, ('a', 'modify'))
	assert len(versions) == 3 and len(calls) == 1 and raw_meta(job, 'rule_bytes') == as_0557


def test_the_growth_scan_measures_a_names_bytes_not_its_stored_form(job, monkeypatch, capsys):
	# review focus 2, a regression guard (on 4496f29 it fails only at scans(), whose paths_longer_than is missing there: what it asserts, no
	# line and the file kept, is the base's behaviour): a file whose name ends in ten bytes that are not UTF-8, each stored as 8 bytes
	# (storable_name()), so its stored path passes the scan's prefilter while its path in V10 is 4,095 bytes, which fits: V9's batch keeps
	# it, with no line. A scan that measured the stored form would leave it out
	seed_monitor(job, {'a': 'a'})
	folder = deep_folder(job, 4094 - 101)
	name = 'f' * 90 + os.fsdecode(b'\xff' * 10)
	file = os.path.join(folder, name)
	write(file, 'kept')
	versions = run_backup(job)
	for number in range(1, 9):
		write(os.path.join(job.monitor, 'a'), f'a{number}')
		versions = backup(job, ('a', 'modify'))
	assert len(versions) == 9 and len(os.fsencode(os.path.join(next_folder(next_folder(versions[-1])), rel_of(job, file)))) == 4095
	assert len(rv.storable_name(rel_of(job, file)).encode('utf-8')) == len(os.fsencode(rel_of(job, file))) + 70
	calls = scans(monkeypatch)
	write(os.path.join(job.monitor, 'a'), 'a9')
	capsys.readouterr()
	versions = backup(job, ('a', 'modify'))
	assert len(calls) == 1 and rel_of(job, file) in calls[0]
	assert not_backed_up(capsys) == {}
	assert len(versions) == 10 and listed(versions[-1], job, folder) == [name] and read_in(versions[-1], job, folder, name) == 'kept'


def test_at_v8_a_move_of_an_entry_at_4095_bytes_in_v9_to_a_short_name_is_left_out_at_its_source_and_copied_to_its_target(job, capsys):
	# fails on 4e5750b (its inode assert: it renamed the file, so V9's g was V8's inode): the growth scan of V9's batch takes every row at its
	# place in the version, whatever the batch moves (spec 1; R16): the file, 4,095 bytes in V9 and 4,096 in V10, is left out of V9 at its
	# source place, with no line, as the tree holds nothing there any more, and its move, which finds no source in the version, copies it
	# to its target, where it fits. V9 holds g as a new copy, not the inode (a rename would have kept it: that is given up, in the one batch
	# a digit, for the scan to be a function of the rows alone), V8 keeps the file at its old place, and there is no line. ( 4496f29
	# measured a move's source one number on, V10, and deleted and copied it too )
	folder, file = nine_versions(job, with_file=True)
	target = os.path.join(job.monitor, 'g')
	os.rename(file, target)
	capsys.readouterr()
	versions = as_daemon(job, (target, file))
	assert not_backed_up(capsys) == {}
	assert len(versions) == 10 and read(os.path.join(versions[-1], 'g')) == 'kept' and listed(versions[-1], job, folder) == []
	assert read_in(versions[-2], job, folder, 'f' * 100) == 'kept'
	assert os.lstat(os.path.join(versions[-1], 'g')).st_ino != inode_in(versions[-2], job, folder, 'f' * 100)
	assert tracked(job, 'g') and not tracked(job, rel_of(job, file))


def test_at_v8_a_move_of_a_folder_holding_an_entry_at_4095_bytes_in_v9_to_a_shorter_name_leaves_it_out_at_its_source_and_copies_it_to_its_target(job, capsys):
	# fails on 5d936d2 (R11): the scan of V9's batch measured the rows under a folder moved away at their source path, where they no
	# longer are, so it left the file out before the replay with a NOT BACKED UP line naming a path gone from the tree, and the verification
	# copied it back. The scan takes every row at its place in the version (R16) and logs a line only while the tree holds something there:
	# the file, 4,095 bytes in V9 and 4,096 in V10, is left out at its source place with no line, as the folder moved; the folder is
	# renamed with no row under it, and the verification of the target, which a folder's move touches, copies the file there, where it
	# fits: V9 holds it as a new copy, not the source's inode (a rename would have kept it: given up, in the one batch a digit, for the
	# scan to be a function of the rows alone), V8 keeps it at the old place, there is no line, and the batch commits. ( It fails on
	# 4e5750b too, at its inode assert: that code renamed the folder with the file in it )
	folder, file = nine_versions(job, with_file=True)
	target = os.path.join(os.path.dirname(folder), 'e')
	os.rename(folder, target)
	capsys.readouterr()
	versions = as_daemon(job, (target + '/', folder))
	assert not_backed_up(capsys) == {}
	assert len(versions) == 10 and listed(versions[-1], job, target) == ['f' * 100] and read_in(versions[-1], job, target, 'f' * 100) == 'kept'
	assert read_in(versions[-2], job, folder, 'f' * 100) == 'kept'
	assert inode_in(versions[-1], job, target, 'f' * 100) != inode_in(versions[-2], job, folder, 'f' * 100)
	assert tracked(job, rel_of(job, os.path.join(target, 'f' * 100))) and not tracked(job, rel_of(job, file))


def test_at_v8_a_delete_of_the_folder_holding_an_entry_at_4095_bytes_in_v9_has_no_line(job, capsys):
	# pin: the growth scan of V9's batch leaves out no row the batch deletes, nor one under a folder it deletes (the file is 4,095 bytes in
	# V9, 4,096 in V10): the delete takes it out of V9 anyway, and a NOT BACKED UP line would name a file that is gone. V9 lacks the folder,
	# V8 keeps the file. ( Only the deletes are looked at: what a batch moves is taken at its place in the version like any other row )
	folder, file = nine_versions(job, with_file=True)
	parent = os.path.dirname(folder)
	shutil.rmtree(folder)
	capsys.readouterr()
	versions = backup(job, (rel_of(job, folder) + '/', 'delete'))
	assert not_backed_up(capsys) == {}
	assert len(versions) == 10 and listed(versions[-1], job, parent) == [] and not tracked(job, rel_of(job, file))
	assert read_in(versions[-2], job, folder, 'f' * 100) == 'kept'


def test_a_vault_spelled_longer_runs_the_scan_once_and_names_what_it_put_past(job, monkeypatch, capsys):
	# fails on 4496f29 (no scan): a vault reached through a path one byte longer lengthens every version at once, between two batches, so
	# a file of 4,095 bytes is 4,096 in the version written, past the limit, where the writer can neither record nor remove it by path. The
	# next batch's scan names it with its own line and leaves it (Q22); the batch after it scans nothing
	seed_monitor(job, {'a': 'a'})
	folder = deep_folder(job, 4095 - 101)
	file = os.path.join(folder, 'f' * 100)
	write(file, 'kept')
	run_backup(job)
	write(os.path.join(job.monitor, 'a'), 'a1')
	versions = backup(job, ('a', 'modify'))
	assert len(versions) == 2
	longer = spelled_longer(job, 1)
	# the version view oracle reads each version by path, and the longer spelling's V2 holds an entry no path names
	monkeypatch.setattr(rv, 'do_backup', view_truth._wrapped or rv.do_backup)
	calls = scans(monkeypatch)
	write(os.path.join(job.monitor, 'a'), 'a2')
	capsys.readouterr()
	versions = backup(longer, ('a', 'modify'))
	assert len(calls) == 1 and not_backed_up(capsys) == {file: [PAST]}
	assert len(versions) == 3 and len(os.fsencode(os.path.join(versions[-1], rel_of(job, file)))) == 4096
	assert listed(versions[-1], longer, folder) == ['f' * 100] and tracked(longer, rel_of(job, file))
	write(os.path.join(job.monitor, 'a'), 'a3')
	versions = backup(longer, ('a', 'modify'))
	assert len(versions) == 4 and len(calls) == 1 and not_backed_up(capsys) == {}


def test_a_folder_renamed_longer_so_one_file_passes_leaves_that_file_out(job, monkeypatch, capsys):
	# fails on 5794ead: the rename put the file at 4,096 bytes in the version, and the next batch in that folder fails "recording ...
	# failed". It fails on 84a0935 too, at the bound_lines() assert: the bound logged the line itself there. A folder renamed one byte
	# longer, holding a file of a 100-byte name at 4,095 bytes and a short one: the rename is made, the file left out first at its old
	# place, the version before keeps it, the line naming its monitored path at the target is the batch's verification's ( the bound
	# logs none ), and the next batch in that folder commits
	seed_monitor(job, {'a': 'a'})
	folder = deep_folder(job, 4095 - 101)
	write(os.path.join(folder, 'f' * 100), 'kept')
	write(os.path.join(folder, 'g'), 'g')
	run_backup(job)
	target = folder + 'x'
	os.rename(folder, target)
	capsys.readouterr()
	from_bound = bound_lines(monkeypatch)
	versions = as_daemon(job, (target + '/', folder))
	assert from_bound == []
	assert not_backed_up(capsys) == {os.path.join(target, 'f' * 100): [LEFT_OUT]}
	assert len(versions) == 2 and listed(versions[-1], job, target) == ['g'] and read_in(versions[-2], job, folder, 'f' * 100) == 'kept'
	assert not tracked(job, rel_of(job, os.path.join(folder, 'f' * 100))) and not tracked(job, rel_of(job, os.path.join(target, 'f' * 100)))
	write(os.path.join(target, 'g'), 'g2')
	versions = backup(job, (rel_of(job, os.path.join(target, 'g')), 'modify'))
	assert len(versions) == 3 and read_in(versions[-1], job, target, 'g') == 'g2'


@pytest.mark.parametrize('taken_by', ['a_link', 'a_folder_with_a_link_in_it', 'nothing'])
def test_a_row_the_bound_leaves_out_goes_by_its_place_only_through_real_folders(job, monkeypatch, capsys, taken_by):
	# FAILS where a row's place is taken out by its path alone (but for 'nothing', the plain rename, which is a pin): a deep folder renamed one byte longer, whose old name, or a name in a folder made
	# anew there, the same batch gives to a link. Nothing of the rows is in the version by then, so they go alone, as a delete's do, and the version comes out as the monitored folder is
	seed_monitor(job, {'a': 'a'})
	folder = deep_folder(job, 4095 - 101)
	write(os.path.join(folder, 'f' * 100), 'kept')
	write(os.path.join(folder, 'g'), 'g')
	run_backup(job)
	top, second = rel_of(job, folder).split('/')[:2]
	old, aside, new = (os.path.join(job.monitor, name) for name in (top, 'aside', top + 'x'))
	os.rename(old, aside)
	link = None if taken_by == 'nothing' else old if taken_by == 'a_link' else os.path.join(old, second)
	made = []
	if link:
		if link != old:
			os.mkdir(old)
			made.append(('create', old + '/'))
		os.symlink('nowhere', link)
		made.append(('create', link))
	os.rename(aside, new)
	real, remove_queued = [], rv.TreeWriter.remove_queued
	def looked_at(writer, rel, *args):
		real.append(rv.real_folders_to(writer.tree, rel, missing_ok=True))
		return remove_queued(writer, rel, *args)
	monkeypatch.setattr(rv.TreeWriter, 'remove_queued', looked_at)
	capsys.readouterr()
	versions = watched(job, ('move', aside + '/', old), *made, ('move', new + '/', aside))
	moved = os.path.join(new, os.path.relpath(folder, old))
	assert all(real) and (link or real == [True]) and not_backed_up(capsys) == {os.path.join(moved, 'f' * 100): [LEFT_OUT]}
	assert listed(versions[-1], job, moved) == ['g'] and (not link or os.readlink(os.path.join(versions[-1], rel_of(job, link))) == 'nowhere')


def test_a_row_the_bound_leaves_out_reads_as_deleted_and_never_moved_to_the_target(job):
	# fails on 2eb0edd: the change list held the folder's move alone, so history said the file the bound left out at its old place moved
	# to the target, a place no version holds. Its delete comes first in the list (spec section 9): it reads as deleted, and the folder's
	# other file as moved with the folder
	seed_monitor(job, {'a': 'a'})
	folder = deep_folder(job, 4095 - 101)
	file = os.path.join(folder, 'f' * 100)
	write(file, 'kept')
	write(os.path.join(folder, 'g'), 'g')
	run_backup(job)
	target = folder + 'x'
	os.rename(folder, target)
	assert len(as_daemon(job, (target + '/', folder))) == 2
	kept = rv.list_versions(job.job_vault)
	history = rv.file_history(job.job_vault, kept, job.monitor, rel_of(job, file))
	assert [(row.version.number, rv.history_label(row)) for row in history] == [(1, 'deleted'), (0, 'oldest kept copy')]
	changes = rv.path_changes(kept[-1].change_list, file)
	assert (changes.row.event, changes.moved_to) == ('delete', None)
	assert rv.path_changes(kept[-1].change_list, os.path.join(target, 'g')).moved_from == os.path.join(folder, 'g')


def listed_rows(job):
	'''The newest version's change list, each row as (event, monitored path).'''
	return [(row.event, row.path) for row in rv.iter_change_list(rv.list_versions(job.job_vault)[-1].change_list)]


def test_a_row_the_bound_leaves_out_is_listed_just_before_its_folders_move(job):
	# fails on 2172c36: the bound's rows were written first, before every entry of the batch, so a modify of a, met before the folder's
	# move, was listed after the delete the move's bound made: the list read delete f, modify a, move. Each bound row is written just
	# before its move's row, in the order things happened ( what the batch did at a place under the folder before its move is the
	# collapse's to move to the new place: a create, a modify or an attrib there never stays at the old one, so history reads the same
	# either way; a move into the folder does stay, and is listed at the old place before the folder's move: the next test )
	seed_monitor(job, {'a': 'a'})
	folder = deep_folder(job, 4095 - 101)
	file = os.path.join(folder, 'f' * 100)
	write(file, 'kept')
	write(os.path.join(folder, 'g'), 'g')
	run_backup(job)
	write(os.path.join(job.monitor, 'a'), 'a1')
	target = folder + 'x'
	os.rename(folder, target)
	raw = [rv.ChangeEvent(1.0, False, 'modify', os.path.join(job.monitor, 'a'), None), rv.ChangeEvent(2.0, True, 'move', target, folder)]
	assert len(run_backup(job, rv.change_events_to_backup_entries(deque(raw), job.monitor), touched=rv.touched_scopes(raw, job.monitor))) == 2
	assert listed_rows(job) == [('modify', os.path.join(job.monitor, 'a')), ('delete', file), ('move', target + '/')]
	assert rv.path_changes(rv.list_versions(job.job_vault)[-1].change_list, file).row.event == 'delete'


def test_a_move_into_a_folder_before_the_folders_move_is_listed_at_the_old_place_before_the_bound_rows(job):
	# fails on 2172c36 ( the bound's row first: delete, move, move ): a file moved into the folder before the folder's own move stays at the
	# old place ( the collapse carries only a create, a modify and an attrib to the new one ), the folder's bound leaves out the row it
	# made there, and the list reads in the order things happened: the move into the folder, the delete of its row, the folder's move.
	# history reads the same for these paths either way
	seed_monitor(job, {'a': 'a', 'y': 'y'})
	folder = deep_folder(job, 4095 - 101)
	write(os.path.join(folder, 'g'), 'g')
	run_backup(job)
	source = os.path.join(job.monitor, 'y')
	moved = os.path.join(folder, 'f' * 100)
	os.rename(source, moved)
	target = folder + 'x'
	os.rename(folder, target)
	raw = [rv.ChangeEvent(1.0, False, 'move', moved, source), rv.ChangeEvent(2.0, True, 'move', target, folder)]
	assert len(run_backup(job, rv.change_events_to_backup_entries(deque(raw), job.monitor), touched=rv.touched_scopes(raw, job.monitor))) == 2
	assert listed_rows(job) == [('move', moved), ('delete', moved), ('move', target + '/')]
	kept = rv.list_versions(job.job_vault)
	assert rv.path_changes(kept[-1].change_list, moved).row.event == 'delete'


def test_a_row_the_growth_scan_leaves_out_that_the_batch_moves_to_a_left_out_place_has_one_delete_row(job):
	# fails on 2172c36: the growth scan's row and the move's source delete ( the move is not applied, and its source's row was the scan's to remove ) were
	# both listed, and the folder's history counted 2 deleted for one file. The source delete is not yielded when the scan left it out
	folder, file = nine_versions(job, with_file=True)
	moved = os.path.join(folder, 'g' * 100)
	os.rename(file, moved)
	write(os.path.join(job.monitor, 'a'), 'a9')
	assert len(backup(job, ('a', 'modify'), (rel_of(job, moved), 'move', rel_of(job, file)))) == 10
	assert listed_rows(job) == [('delete', file), ('modify', os.path.join(job.monitor, 'a'))]
	kept = rv.list_versions(job.job_vault)
	assert rv.folder_history(job.job_vault, kept, job.monitor, rel_of(job, folder))[0].counts['delete'] == 1


def test_a_move_not_applied_reads_as_the_delete_of_its_source_even_when_the_batch_makes_the_source_again(job):
	# fails on 2172c36: the source's row was asked at the end of the replay, where mkdir a had put a row back: no delete was listed, and
	# history showed a/ created with no removal of the old a/'s files. It is asked at the move, where the fallback removed it
	seed_monitor(job, {'a/f': 'f', 'k': 'k'})
	folder = deep_folder(job, 4000)
	run_backup(job)
	target = os.path.join(folder, 'm' * 95)
	os.rename(os.path.join(job.monitor, 'a'), target)
	os.mkdir(os.path.join(job.monitor, 'a'))
	raw = [rv.ChangeEvent(1.0, True, 'move', target, os.path.join(job.monitor, 'a')), rv.ChangeEvent(2.0, True, 'create', os.path.join(job.monitor, 'a'), None)]
	assert len(run_backup(job, rv.change_events_to_backup_entries(deque(raw), job.monitor), touched=rv.touched_scopes(raw, job.monitor))) == 2
	assert listed_rows(job) == [('delete', os.path.join(job.monitor, 'a/')), ('create', os.path.join(job.monitor, 'a/'))]


def test_a_move_to_a_longer_place_whose_bound_fits_lists_no_rows(job, monkeypatch):
	# pin: a folder renamed one byte longer far from the limit costs the bound's one range query (longest_under(), counted: it is a
	# regression guard, failing on 5794ead, which has none, and with leave_out_moved() removed) and lists no rows (iter_under()). A move to
	# a place no longer in bytes costs none: test_a_folder_move_to_a_place_no_longer_...
	seed_monitor(job, {'a': 'a', 'd/e/f': 'f', 'd/g': 'g'})
	run_backup(job)
	listings, bounds = [], []
	real_iter, real_bound = rv.VaultManifest.iter_under, rv.VaultManifest.longest_under
	def counted_iter(self, folder):
		listings.append(folder)
		return real_iter(self, folder)
	def counted_bound(self, folder):
		bounds.append(folder)
		return real_bound(self, folder)
	monkeypatch.setattr(rv.VaultManifest, 'iter_under', counted_iter)
	monkeypatch.setattr(rv.VaultManifest, 'longest_under', counted_bound)
	os.rename(os.path.join(job.monitor, 'd'), os.path.join(job.monitor, 'dx'))
	versions = backup(job, ('dx/', 'move', 'd/'))
	assert len(versions) == 2 and read(os.path.join(versions[-1], 'dx', 'e', 'f')) == 'f' and listings == [] and bounds == ['d/']


def test_at_v8_a_move_of_a_folder_holding_an_entry_at_4095_bytes_in_v9_to_a_name_as_long_leaves_it_out(job, monkeypatch, capsys):
	# fails on 5794ead (R11): the growth scan of V9's batch took the rows under a folder moved away out of its lists, and nothing measured
	# them at the target, so the file was renamed into V9 at 4,095 bytes, 4,096 in V10, with no line. The scan takes every row at its place
	# in the version: the file is left out of V9 at its source place first ( no line from the scan, as the tree holds nothing there now ),
	# the folder is renamed with no row under it, the verification of the target finds the file lacking and, as the target could not hold
	# it, logs its line naming the target, and V8 keeps it. It fails on 84a0935 too, at the bound_lines() assert: the bound logged the
	# line itself there, and logs none now
	folder, file = nine_versions(job, with_file=True)
	target = folder[:-1] + 'e'
	os.rename(folder, target)
	capsys.readouterr()
	from_bound = bound_lines(monkeypatch)
	versions = as_daemon(job, (target + '/', folder))
	assert from_bound == []
	assert not_backed_up(capsys) == {os.path.join(target, 'f' * 100): [LEFT_OUT]}
	assert len(versions) == 10 and listed(versions[-1], job, target) == [] and read_in(versions[-2], job, folder, 'f' * 100) == 'kept'



def test_a_delete_of_an_entry_past_the_limit_beside_its_top_folders_delete_has_no_line(job, monkeypatch, capsys):
	# fails on af2f337 (R12): the file's own delete is refused, as it is past the limit in V10, and logged "this version keeps it", then
	# the delete of the folder at the top of its path, recorded by one exchange, removes it with all under it. Under a folder the batch
	# deletes, a row's refused delete has no line, and the version lacks the folder
	folder, file = held_at_4096_in_v10(job, monkeypatch)
	top = os.path.join(job.monitor, rel_of(job, folder).split('/')[0])
	shutil.rmtree(top)
	capsys.readouterr()
	versions = backup(job, (rel_of(job, file), 'delete'), (rel_of(job, top) + '/', 'delete'))
	assert not_backed_up(capsys) == {}
	assert len(versions) == 12 and not os.path.lexists(os.path.join(versions[-1], rel_of(job, top))) and not tracked(job, rel_of(job, file))


def test_a_move_of_a_folder_holding_an_entry_already_past_names_it_at_its_place_and_fails_the_batch(job, monkeypatch, capsys):
	# fails on 5794ead (R11): the growth scan took the rows under a folder moved away out of its lists, and nothing named the file. The
	# folder at the top of its path, moved to a name as long in the batch that runs the scan, holds the file already past the limit in
	# V10: the scan names it PAST at its place in the version ( its monitored path before the move, where the vault holds it: it never
	# reaches the target ), and leaves it; the rename's record of its source, by hard links, walks the file by its path and fails, as a
	# change in its folder does (the line says so), and no version is made
	folder, file = held_at_4096_in_v10(job, monkeypatch)
	versions = committed_versions(job)
	top = rel_of(job, folder).split('/')[0]
	target = 'e' * len(top)
	os.rename(os.path.join(job.monitor, top), os.path.join(job.monitor, target))
	capsys.readouterr()
	with pytest.raises(rv.JobFailure, match='recording'):
		backup(job, (target + '/', 'move', top + '/'))
	assert not_backed_up(capsys) == {file: [PAST]}
	assert committed_versions(job) == versions


# ---- round 0.55.7 Task 4, fix round 1


def test_a_folder_renamed_one_byte_longer_whose_stored_name_is_shorter_leaves_its_file_out(job, monkeypatch, capsys):
	# fails on 541656a: the bound's gate compared the stored names, where a byte that is not UTF-8 is 8 bytes ( review focus 2 ), so a
	# folder `ddd\xff` renamed `dddzz` is one byte longer and 6 shorter stored; the bound was skipped, the rename put the file at 4,096 bytes
	# in the version, and the batch fails "File name too long", as does the next one in that folder. The gate counts the paths' bytes: the
	# file is left out first, the version before keeps it, its line naming its monitored path at the target is the verification's ( the
	# bound logs none: the bound_lines() assert fails on 84a0935, where the bound logged it ), and the batch commits
	seed_monitor(job, {'a': 'a'})
	parent = deep_folder(job, 4095 - 101 - 5)
	folder = os.path.join(parent, 'ddd' + os.fsdecode(b'\xff'))
	os.mkdir(folder)
	assert version_bytes(job) + len(os.fsencode(folder)) - len(os.fsencode(job.monitor)) == 4095 - 101
	write(os.path.join(folder, 'f' * 100), 'kept')
	write(os.path.join(folder, 'g'), 'g')
	run_backup(job)
	target = os.path.join(parent, 'dddzz')
	os.rename(folder, target)
	capsys.readouterr()
	from_bound = bound_lines(monkeypatch)
	versions = as_daemon(job, (target + '/', folder))
	assert from_bound == []
	assert not_backed_up(capsys) == {os.path.join(target, 'f' * 100): [LEFT_OUT]}
	assert len(versions) == 2 and listed(versions[-1], job, target) == ['g'] and read_in(versions[-2], job, folder, 'f' * 100) == 'kept'
	assert not tracked(job, rel_of(job, os.path.join(folder, 'f' * 100))) and not tracked(job, rel_of(job, os.path.join(target, 'f' * 100)))
	write(os.path.join(target, 'g'), 'g2')
	versions = backup(job, (rel_of(job, os.path.join(target, 'g')), 'modify'))
	assert len(versions) == 3 and read_in(versions[-1], job, target, 'g') == 'g2'


@pytest.mark.parametrize('then', ['delete', 'move'])
def test_a_row_the_bound_leaves_out_whose_place_at_the_target_the_batch_deletes_or_moves_away_has_no_line(job, capsys, then):
	# pin ( R13; it failed on 541656a ): the file is left out of the version before the rename ( at its old place, so that no later delete
	# or move by path meets it past the limit ), and a NOT BACKED UP line would name a path the batch took out of the tree. The bound logs
	# no line, and the verification, which walks the target as the tree stands, finds nothing lacking there: the version holds the row
	# neither at the old place nor at the target, a move to a short place copies it, and the batch commits. Run as the daemon runs a batch
	seed_monitor(job, {'a': 'a'})
	folder = deep_folder(job, 4095 - 101)
	write(os.path.join(folder, 'f' * 100), 'kept')
	write(os.path.join(folder, 'g'), 'g')
	run_backup(job)
	target = folder + 'x'
	os.rename(folder, target)
	moved = os.path.join(target, 'f' * 100)
	events = [(target + '/', folder)]
	if then == 'delete':
		os.remove(moved)
		events.append((moved, None))
	else:
		os.rename(moved, os.path.join(job.monitor, 'y'))
		events.append((os.path.join(job.monitor, 'y'), moved))
	capsys.readouterr()
	versions = as_daemon(job, *events)
	assert not_backed_up(capsys) == {}
	assert len(versions) == 2 and listed(versions[-1], job, target) == ['g'] and read_in(versions[-2], job, folder, 'f' * 100) == 'kept'
	assert not tracked(job, rel_of(job, os.path.join(folder, 'f' * 100))) and not tracked(job, rel_of(job, moved))
	assert tracked(job, 'y') == (then == 'move') and (then == 'delete' or read(os.path.join(versions[-1], 'y')) == 'kept')


def test_a_past_row_under_a_folder_the_verification_deletes_has_no_keeps_it_line(job, monkeypatch, capsys):
	# fails on 541656a (R12, the verification's share): a folder gone from the tree whose delete event the batch lost, found by the
	# comparison of its touched scope, is deleted by the verification: the file past the limit in it was refused with a "this version keeps
	# it" line, which the removal of its folders then made false. The folder's rels the verification deletes count as the batch's: no line.
	# Fails on 0.56.4 too where the vault's filesystem refuses link text of 1,024 bytes ( XFS ): the deletes were replayed row by row, the
	# deepest first, so the record of the folder holding the file unfolded the folders above it down to the file and walked it by its path,
	# and the batch failed at every attempt. The folder at the top is deleted whole, exchanged into the version before with all under it, so
	# the batch commits and the version lacks the folder, whatever links the filesystem takes. A first batch records the vault's count, so
	# that the growth scan, which would name the file itself, is not due
	folder, file = held_at_4096_in_v10(job, monkeypatch)
	write(os.path.join(job.monitor, 'a'), 'a11')
	backup(job, ('a', 'modify'))
	top = rel_of(job, folder).split('/')[0]
	shutil.rmtree(os.path.join(job.monitor, top))
	write(os.path.join(job.monitor, 'a'), 'a12')
	capsys.readouterr()
	events = [rv.ChangeEvent(0.0, False, 'modify', os.path.join(job.monitor, 'a'), None), rv.ChangeEvent(1.0, True, 'delete', os.path.join(job.monitor, top), None)]
	versions = backup(job, ('a', 'modify'), touched=rv.touched_scopes(events, job.monitor))
	assert not_backed_up(capsys) == {}
	assert len(versions) == 13 and not os.path.lexists(os.path.join(versions[-1], top))
	assert os.path.isdir(os.path.join(versions[-2], top)) and not os.path.islink(os.path.join(versions[-2], top))


def test_a_move_to_a_shorter_place_of_a_folder_holding_an_entry_already_past_names_it_and_fails_the_batch(job, monkeypatch, capsys):
	# fails on 541656a (R14): the file is past the limit at its source ( a vault spelled one byte longer ), and the folder holding it is
	# renamed one byte shorter, where it would fit; the growth scan took the rows under a folder moved away out of its lists, and the
	# bound looked only at the target, which fits, so nothing named the file: no line, and the batch fails at the rename's record of its
	# source, which walks the file by its path, at every attempt. The scan names it PAST at its place in the version, as the reference
	# promises ( the vault holds it there, never at the target ), and the batch still fails: the line says what lets the job go on, a
	# vault path short enough to hold it again
	seed_monitor(job, {'a': 'a'})
	folder = deep_folder(job, 4095 - 101)
	write(os.path.join(folder, 'f' * 100), 'kept')
	run_backup(job)
	longer = spelled_longer(job, 1)
	# the version view oracle reads each version by path, and V0 holds an entry no path names under the longer spelling ( the batch fails, so V1 is never committed )
	monkeypatch.setattr(rv, 'do_backup', view_truth._wrapped or rv.do_backup)
	target = folder[:-1]
	assert len(os.path.basename(folder)) > 1
	os.rename(folder, target)
	versions = committed_versions(longer)
	capsys.readouterr()
	with pytest.raises(rv.JobFailure, match='recording'):
		backup(longer, (rel_of(job, target) + '/', 'move', rel_of(job, folder) + '/'))
	assert not_backed_up(capsys) == {os.path.join(folder, 'f' * 100): [PAST]}
	assert committed_versions(longer) == versions


def deep_under(job, top, length):
	'''A monitored folder, made, below the monitor's folder top, in names of 200 bytes and a last one of up to 201, whose path in the job's version 0 is length bytes.'''
	room = length - version_bytes(job) - 2 - len(top)
	parts = [top]
	while room > 201:
		parts.append('d' * 200)
		room -= 201
	parts.append('d' * room)
	folder = os.path.join(job.monitor, *parts)
	os.makedirs(folder)
	assert version_bytes(job) + len(os.fsencode(folder)) - len(os.fsencode(job.monitor)) == length
	return folder


def test_a_move_to_a_longer_place_leaves_the_rows_of_a_sibling_whose_name_extends_the_folders_alone(job, capsys):
	# pin: the bound lists the rows under the moved folder's own range ( m/ to m0 ), not those of mx/, which sorts after it: both hold a
	# file at 4,095 bytes, m renamed mmm leaves its file out ( its line the verification's ), and mx's stays, in the tree's version, with no
	# line
	seed_monitor(job, {'a': 'a'})
	moved = deep_under(job, 'm', 4095 - 101)
	sibling = deep_under(job, 'mx', 4095 - 101)
	write(os.path.join(moved, 'f' * 100), 'moved')
	write(os.path.join(sibling, 'f' * 100), 'sibling')
	run_backup(job)
	target = os.path.join(job.monitor, 'mmm', *os.path.relpath(moved, os.path.join(job.monitor, 'm')).split('/'))
	os.rename(os.path.join(job.monitor, 'm'), os.path.join(job.monitor, 'mmm'))
	capsys.readouterr()
	versions = as_daemon(job, (os.path.join(job.monitor, 'mmm') + '/', os.path.join(job.monitor, 'm')))
	assert not_backed_up(capsys) == {os.path.join(target, 'f' * 100): [LEFT_OUT]}
	assert len(versions) == 2 and listed(versions[-1], job, target) == [] and read_in(versions[-2], job, moved, 'f' * 100) == 'moved'
	assert listed(versions[-1], job, sibling) == ['f' * 100] and read_in(versions[-1], job, sibling, 'f' * 100) == 'sibling'
	assert tracked(job, rel_of(job, os.path.join(sibling, 'f' * 100))) and not tracked(job, rel_of(job, os.path.join(target, 'f' * 100)))


def test_a_move_into_a_folder_whose_subfolder_would_pass_the_limit_leaves_out_the_subfolder_with_one_line(job, capsys):
	# pin: a folder's move to another parent, deep in the tree, puts its subfolder ss at 4,096 bytes ( the folder itself at 4,093, a file
	# h in it at 4,095 ): the bound leaves ss out whole, and the verification logs one line naming it, none for the files under it, the
	# version holds none of them, and the folder is renamed there with h
	seed_monitor(job, {'a': 'a', 'D/ss/f1': 'f1', 'D/ss/f2': 'f2', 'D/h': 'h'})
	deep = deep_folder(job, 4091)
	run_backup(job)
	target = os.path.join(deep, 'D')
	os.rename(os.path.join(job.monitor, 'D'), target)
	capsys.readouterr()
	versions = as_daemon(job, (target + '/', os.path.join(job.monitor, 'D')))
	assert not_backed_up(capsys) == {os.path.join(target, 'ss'): [LEFT_OUT]}
	assert len(versions) == 2 and listed(versions[-1], job, target) == ['h'] and read_in(versions[-2], job, os.path.join(job.monitor, 'D', 'ss'), 'f1') == 'f1'
	assert not any(tracked(job, rel_of(job, os.path.join(base, 'ss', name))) for base in (target, os.path.join(job.monitor, 'D')) for name in ('f1', 'f2'))
	assert not tracked(job, rel_of(job, os.path.join(target, 'ss')) + '/') and tracked(job, rel_of(job, os.path.join(target, 'h')))


def test_a_deleted_folder_past_the_limit_itself_keeps_its_own_line_and_the_row_under_it_has_none(job, monkeypatch, capsys):
	# pin ( R12 ): a vault spelled 102 bytes longer puts the folder at 4,096 bytes, and the file in it at 4,197, both past the limit. Their
	# deletes in one batch are refused, as the version keeps them, with one line, the folder's, which covers all under it. A first batch
	# records the vault's count, so that the growth scan, which would name the folder itself, is not due
	seed_monitor(job, {'a': 'a'})
	folder = deep_folder(job, 4095 - 101)
	file = os.path.join(folder, 'f' * 100)
	write(file, 'kept')
	run_backup(job)
	longer = spelled_longer(job, 102)
	# the version view oracle reads each version by path, and the longer spelling's V1 holds entries no path names
	monkeypatch.setattr(rv, 'do_backup', view_truth._wrapped or rv.do_backup)
	write(os.path.join(job.monitor, 'a'), 'a1')
	backup(longer, ('a', 'modify'))
	shutil.rmtree(folder)
	write(os.path.join(job.monitor, 'a'), 'a2')
	capsys.readouterr()
	versions = backup(longer, (rel_of(job, file), 'delete'), (rel_of(job, folder) + '/', 'delete'), ('a', 'modify'))
	assert not_backed_up(capsys) == {folder: [KEPT]}
	assert len(versions) == 3 and tracked(longer, rel_of(job, file)) and tracked(longer, rel_of(job, folder) + '/')


# ---- round 0.55.7 Task 4, fix round 2


def test_a_move_of_a_folder_holding_an_entry_already_past_under_a_subfolder_the_bound_selects_names_the_entry_and_then_fails_or_takes_the_subfolder_whole(job, monkeypatch, capsys):
	# fails on eebc1fb (R15): the file is past the limit at its source ( a vault spelled one byte longer, so 4,096 bytes ) in a subfolder that
	# fits there ( 3,995 ), and the folder at the top of its path is renamed 101 bytes longer, so that the subfolder, at 4,096 at the target,
	# is the row the bound selects: the loop skipped the file under it before the past check, left the subfolder out, and the leave-out's
	# record of it walked the file by its path: the batch failed "recording ...", before any line, with none for the file. The scan names
	# the file PAST at its place in the version before anything is recorded ( R16: the bound has no past rule of its own, and keeps no
	# folder whole ), and the bound leaves the subfolder out like any other. What the leave-out's record then does depends on the vault
	# filesystem's link limit ( long_links_fit() ): where link text of 1,024 bytes is refused ( XFS ), the unfold of the folders above the
	# subfolder descends to the file and fails on it, the failure naming the subfolder's record and the file's path, and no version is made;
	# where it is not ( tmpfs, ext4, f2fs ), the subfolder's forward link fits, so the record exchanges the subfolder whole into the version
	# before, file and all, and the batch commits: V0 keeps the file, V1 holds the folder with neither the subfolder nor a row for it ( the
	# PAST line said "this version keeps it": R16's accepted Call to confirm 3 )
	seed_monitor(job, {'a': 'a'})
	subfolder = deep_under(job, 'F', 4095 - 101)
	write(os.path.join(subfolder, 'f' * 100), 'kept')
	run_backup(job)
	longer = spelled_longer(job, 1)
	# the version view oracle reads each version by path, and the longer spelling's V0 holds an entry no path names
	monkeypatch.setattr(rv, 'do_backup', view_truth._wrapped or rv.do_backup)
	target = os.path.join(job.monitor, 'F' * 102)
	os.rename(os.path.join(job.monitor, 'F'), target)
	versions = committed_versions(longer)
	capsys.readouterr()
	if long_links_fit(job):
		made = backup(longer, ('F' * 102 + '/', 'move', 'F/'))
		assert not_backed_up(capsys) == {os.path.join(subfolder, 'f' * 100): [PAST]}
		assert len(made) == len(versions) + 1 and made[:-1] == versions and not tracked(longer, rel_of(job, os.path.join(subfolder, 'f' * 100)))
		assert read_in(made[0], job, subfolder, 'f' * 100) == 'kept' and os.path.lexists(os.path.join(made[-1], 'F' * 102))
	else:
		with pytest.raises(rv.JobFailure, match='recording') as failure:
			backup(longer, ('F' * 102 + '/', 'move', 'F/'))
		assert not_backed_up(capsys) == {os.path.join(subfolder, 'f' * 100): [PAST]}
		assert str(failure.value).startswith(f'recording {rel_of(job, subfolder)} in ') and ('/' + 'f' * 100 + "'") in str(failure.value)
		assert tracked(longer, rel_of(job, os.path.join(subfolder, 'f' * 100))) and committed_versions(longer) == versions


# ---- round 0.55.7 Task 4, the design check


def test_a_folder_at_the_edge_whose_only_row_is_one_already_past_that_the_batch_moves_away_stays_whole_and_the_row_is_named(job, monkeypatch, capsys):
	# fails on 4e5750b ( HD2-1 ): the growth scan took the rows under a folder moved away out of its lists, so the folder F at the edge ( 4,095
	# bytes in V9, 4,096 in V10 ) looked as if it held no row already past, was left out, and its record walked M ( 4,097 bytes in V9 ) by its
	# path: "recording ... failed: File name too long", with no line, at every attempt. The scan looks at every row: M is named at its place,
	# F stays whole, the move's source is kept as a delete keeps it, its target copied, and the batch commits
	seed_monitor(job, {'a': 'a'})
	f = deep_folder(job, 4093)
	m = os.path.join(f, 'm')
	os.mkdir(m)
	versions = run_backup(job)
	for number in range(1, 9):
		write(os.path.join(job.monitor, 'a'), f'a{number}')
		versions = backup(job, ('a', 'modify'))
	longer = spelled_longer(job, 2)
	monkeypatch.setattr(rv, 'do_backup', view_truth._wrapped or rv.do_backup)
	os.rename(m, os.path.join(job.monitor, 'q'))
	capsys.readouterr()
	versions = as_daemon(longer, (os.path.join(job.monitor, 'q') + '/', m))
	assert not_backed_up(capsys) == {m: [PAST]}
	assert len(versions) == 10 and tracked(longer, rel_of(job, f) + '/') and tracked(longer, rel_of(job, m) + '/') and tracked(longer, 'q/')


def test_on_a_vault_with_two_renames_a_row_already_past_under_a_folder_the_batch_moves_is_named_before_the_batch_fails(job, monkeypatch, capsys):
	# fails on 4e5750b ( O1 ): on a vault with no rename exchange the batch's first records walk the move's source and fail before the bound
	# could name the row: no line at any attempt. The scan names it at its place before anything is recorded
	def refused(a, b):
		raise OSError(errno.EINVAL, os.strerror(errno.EINVAL), a, None, b)
	monkeypatch.setattr(rv, 'rename_exchange', refused)
	folder, file = held_at_4096_in_v10(job, monkeypatch)
	versions = committed_versions(job)
	top = rel_of(job, folder).split('/')[0]
	target = 'e' * len(top)
	os.rename(os.path.join(job.monitor, top), os.path.join(job.monitor, target))
	capsys.readouterr()
	with pytest.raises(rv.JobFailure, match='recording'):
		as_daemon(job, (os.path.join(job.monitor, target) + '/', os.path.join(job.monitor, top)))
	assert not_backed_up(capsys) == {file: [PAST]}
	assert committed_versions(job) == versions


def test_a_folder_move_to_a_place_no_longer_in_a_batch_that_runs_the_scan_asks_no_bound(job, monkeypatch):
	# fails on 4e5750b: its bound ran for every folder move of a batch whose scan was due ( the V9 batch here ), asking longest_under() once
	# ( `bounds == ['d...d/']` ). The scan takes every row at its place, so a move to a place no longer in bytes needs no bound, whether or
	# not the scan is due
	folder, file = nine_versions(job, with_file=False)
	bounds = []
	real_bound = rv.VaultManifest.longest_under
	monkeypatch.setattr(rv.VaultManifest, 'longest_under', lambda self, at: bounds.append(at) or real_bound(self, at))
	target = folder[:-1] + 'e'
	os.rename(folder, target)
	versions = as_daemon(job, (target + '/', folder))
	assert len(versions) == 10 and bounds == []


def test_a_folder_holding_an_entry_already_past_renamed_longer_when_no_scan_is_due_logs_no_second_line_and_the_failure_names_the_path(job, monkeypatch, capsys):
	# fails on 4e5750b ( HC1, on a vault with rename exchange ): the scan of an earlier batch named the file already past the limit ( a vault
	# spelled one byte longer ), at its place; a later batch, whose scan is not due, renames its folder one byte longer. The bound of 4e5750b
	# named the file a second time, at the target. Only the scan names a row already past, once: this batch logs no line, and the batch
	# fails at the bound's leave-out's own record of the file, which reaches it by its path in the version, past the limit ( on a vault
	# with one rename, the test's; on two renames the batch's first record of the moved folder fails first, on the same path; the call
	# that meets the path depends on the vault filesystem's link limit: where the forward link's text does not fit ( XFS takes links up to
	# 1,023 bytes ) the unfold's write of the link is refused and it holds the file itself, so keep_entry()'s lstat of the file's path in the
	# tree fails, which record() names, "recording <file> in ... failed", and where it fits ( tmpfs, ext4, f2fs ) the look at the file's
	# forward link, which fails the attempt with the version look's line, "cannot look at <path> in the version" ), the failure naming the file
	seed_monitor(job, {'a': 'a'})
	folder = deep_folder(job, 4095 - 101)
	file = os.path.join(folder, 'f' * 100)
	write(file, 'kept')
	run_backup(job)
	longer = spelled_longer(job, 1)
	# the version view oracle reads each version by path, and the longer spelling's V0 holds an entry no path names
	monkeypatch.setattr(rv, 'do_backup', view_truth._wrapped or rv.do_backup)
	write(os.path.join(job.monitor, 'a'), 'a1')
	capsys.readouterr()
	versions = backup(longer, ('a', 'modify'))
	assert not_backed_up(capsys) == {file: [PAST]} and len(versions) == 2
	target = folder + 'x'
	os.rename(folder, target)
	with pytest.raises(rv.JobFailure) as failure:
		as_daemon(longer, (target + '/', folder))
	names_the_row_past(failure.value, job, file)
	assert not_backed_up(capsys) == {} and committed_versions(longer) == versions


def test_a_row_already_past_under_a_folder_renamed_longer_is_named_once_by_the_scan_and_the_batch_fails_naming_its_path(job, monkeypatch, capsys):
	# pin ( HC3-1, which fix round 4 answered with a skip in the bound's loop, reverted in fix round 5: kept_bytes holds a pool's surplus, so
	# the skip passed over a row a pool's disk still reaches and the rename then put it past the limit, with no line ): the file is past the
	# limit where it stands ( a vault spelled one byte longer, so 4,096 bytes ) in a folder renamed one byte longer, which fits at its target,
	# in the batch whose scan is due. The bound has no rule of its own for a row already past: it selects the file like any row the target
	# could not hold, and its leave-out's own record of the file reaches it by its path in the version, past the limit, and fails ( on a
	# vault with one rename, the test's; on two renames the batch's first record of the moved folder fails first, on the same path; the
	# call that meets the path depends on the vault filesystem's link limit ). The scan names
	# the file PAST once, at its place; the bound logs nothing ( its line is the verification's, never reached ), the row stays tracked, no
	# version is made, and the failure names the file
	seed_monitor(job, {'a': 'a'})
	folder = deep_folder(job, 4095 - 101)
	file = os.path.join(folder, 'f' * 100)
	write(file, 'kept')
	run_backup(job)
	longer = spelled_longer(job, 1)
	# the version view oracle reads each version by path, and the longer spelling's V0 holds an entry no path names
	monkeypatch.setattr(rv, 'do_backup', view_truth._wrapped or rv.do_backup)
	target = folder + 'x'
	os.rename(folder, target)
	versions = committed_versions(longer)
	capsys.readouterr()
	with pytest.raises(rv.JobFailure) as failure:
		as_daemon(longer, (target + '/', folder))
	assert not_backed_up(capsys) == {file: [PAST]}
	# the failing record is the leave-out's own record of the file: its failure names the file on XFS and on tmpfs
	names_the_row_past(failure.value, job, file)
	assert tracked(longer, rel_of(job, file)) and committed_versions(longer) == versions


def test_a_folder_moved_longer_whose_target_cannot_be_listed_has_its_unreadable_line_and_not_the_rows_and_the_batch_commits(job, monkeypatch, capsys):
	# fails on 4e5750b: the bound logged the file's left out line from a look at the tree, and the verification the folder's UNREADABLE
	# line. The line of what a move leaves out is the verification's, from the tree it could list: when it cannot list the moved folder
	# at its target ( EIO at its open ), the batch has the folder's UNREADABLE line alone, the file stays left out of the version, the
	# batch commits, and the next comparison that can list the folder logs the file's line
	seed_monitor(job, {'a': 'a'})
	folder = deep_folder(job, 4095 - 101)
	write(os.path.join(folder, 'f' * 100), 'kept')
	write(os.path.join(folder, 'g'), 'g')
	run_backup(job)
	target = folder + 'x'
	os.rename(folder, target)
	def unlistable():
		raise OSError(errno.EIO, os.strerror(errno.EIO), target)
	on_folder_open(monkeypatch, target, unlistable)
	capsys.readouterr()
	versions = as_daemon(job, (target + '/', folder))
	out = capsys.readouterr()
	text = out.out + out.err
	assert not_backed_up_in(text) == {}
	unreadable = [line for line in text.splitlines() if f'UNREADABLE: {target}: ' in line]
	assert len(unreadable) == 1, text
	assert len(versions) == 2 and read_in(versions[-2], job, folder, 'f' * 100) == 'kept'
	assert not tracked(job, rel_of(job, os.path.join(target, 'f' * 100))) and not tracked(job, rel_of(job, os.path.join(folder, 'f' * 100)))


# ---- the remedy of an entry a version already holds past the limit ( the design check of 2026-11-30 ): the vault's path made short enough to
# hold it again. The remedy removes nothing itself; the job goes on from the three states pinned below

def entry_through(version, rel):
	'''
	The kind of what the version holds at rel (entry_kind()'s letter), looked up through its parent's handle (a path past the limit names
	nothing): None when the last name is not there. A folder missing on the way raises FileNotFoundError: the walk sits outside the catch.
	'''
	fd = os.open(version, os.O_RDONLY | os.O_DIRECTORY)
	try:
		for name in rel.split('/')[:-1]:
			deeper = os.open(name, os.O_RDONLY | os.O_DIRECTORY, dir_fd=fd)
			os.close(fd)
			fd = deeper
		try:
			return rv.entry_kind(os.stat(rel.rsplit('/', 1)[1], dir_fd=fd, follow_symlinks=False).st_mode)
		except FileNotFoundError:
			return None
	finally:
		os.close(fd)


def version_folders(job):
	'''Every version folder of the job's vault, committed or not ( a failed attempt leaves its tree for the next one's roll-forward ).'''
	names = [name for name in os.listdir(job.job_vault) if rv.vault_version_number(name) is not None and os.path.isdir(os.path.join(job.job_vault, name))]
	return [os.path.join(job.job_vault, name) for name in sorted(names, key=rv.vault_version_number)]


@pytest.mark.parametrize('state', ['named', 'after_a_failed_attempt', 'after_a_failed_attempt_at_the_limit', 'after_a_removal_by_hand'])
def test_a_vault_path_made_as_short_as_before_holds_an_entry_past_the_limit_again_and_the_job_goes_on(job, monkeypatch, capsys, state):
	# pin: the way out that the PAST line, the look's line, the reference and docs/limitations.md name. A vault spelled one byte longer puts a file
	# at 4,096 bytes, which the scan names. The folder holding it is then renamed on disk, the same in all three states, and the states differ
	# in what happened before the daemon's batch for that rename runs: nothing ( named ); that batch failed once, which leaves its uncommitted
	# version behind ( after_a_failed_attempt ); or the file unlinked by hand in the newest version, through its folder's handle, before any
	# attempt failed ( after_a_removal_by_hand: pins today's behaviour in this one state only, the row staying, the rename batch failing with
	# the look's line and a change elsewhere after it at the roll-forward; what the docs say of a removal by hand waits on Q29 ). The vault
	# spelled as before, the retry of the same batch commits, through the roll-forward where an attempt failed. The rename puts the file at
	# 4,096 bytes where the vault is spelled short, so that batch leaves it out at its new place with its line, and its row goes. The version
	# before keeps the file, read by its path, but where the hand unlinked it; the version view oracle reads every version by path again, but
	# after the hand's removal; and a full comparison then finds nothing. at_the_limit (round 0.56.3): the retry of after_a_failed_attempt runs
	# with the job over its size limit, so the newest version is summed before the replay, where the row past the limit cannot be looked at and
	# counts nothing: the oldest version goes by the rest, and the entry is still named by the replay's line.
	# That state is met where the vault's link texts stop short of its paths, as on XFS (long_links_fit()); where they fit, the scan refuses
	# first and nothing is summed, so there a symlink() that refuses as XFS does stands in
	if state == 'after_a_failed_attempt_at_the_limit':
		real_symlink = os.symlink
		def short_links(text, path, *args, **kwargs):
			if len(os.fsencode(text)) >= 1024:
				raise OSError(errno.ENAMETOOLONG, os.strerror(errno.ENAMETOOLONG), path)
			return real_symlink(text, path, *args, **kwargs)
		monkeypatch.setattr(os, 'symlink', short_links)
	seed_monitor(job, {'a': 'a'})
	folder = deep_folder(job, 4095 - 101)
	file = os.path.join(folder, 'f' * 100)
	write(file, 'kept')
	run_backup(job)
	rel = rel_of(job, file)
	longer = spelled_longer(job, 1)
	oracle = rv.do_backup
	# the version view oracle reads each version by path: set aside while the vault is spelled longer
	monkeypatch.setattr(rv, 'do_backup', view_truth._wrapped or rv.do_backup)
	write(os.path.join(job.monitor, 'a'), 'a1')
	capsys.readouterr()
	versions = backup(longer, ('a', 'modify'))
	assert not_backed_up(capsys) == {file: [PAST]} and len(versions) == 2
	target = folder + 'x'
	moved = os.path.join(target, 'f' * 100)
	os.rename(folder, target)
	if state != 'named':
		if state == 'after_a_removal_by_hand':
			assert [entry_through(version, rel) for version in version_folders(longer)] == ['f', 'f']
			fd = os.open(os.path.join(versions[-1], os.path.dirname(rel)), os.O_RDONLY | os.O_DIRECTORY)
			try:
				os.unlink('f' * 100, dir_fd=fd)
			finally:
				os.close(fd)
			assert [entry_through(version, rel) for version in version_folders(longer)] == [None, None] and tracked(longer, rel)
		with pytest.raises(rv.JobFailure) as failure:
			as_daemon(longer, (target + '/', folder))
		names_the_row_past(failure.value, job, file)
		# every attempt after it fails too, a change elsewhere among them, in the roll-forward of the version the failed attempt left: at the scan's
		# put-back of its forward links ( "ready for its roll-forward" ), as run where the vault's links fit and after a hand's removal, or, as run
		# on XFS ( the links stop short ) with the file there, in the replay of the roll-forward, at the record of the entry
		assert committed_versions(longer) == versions and len(version_folders(longer)) == 3
		write(os.path.join(job.monitor, 'a'), 'a2')
		at_the_scan = state == 'after_a_removal_by_hand' or long_links_fit(job)
		at_the_limit = state == 'after_a_failed_attempt_at_the_limit'
		with pytest.raises(rv.VaultScanError if at_the_scan else rv.JobFailure) as retry:
			backup(longer, ('a', 'modify'), **({'backup_size_limit': '1'} if at_the_limit else {}))
		assert 'File name too long' in str(retry.value)
		assert ('ready for its roll-forward' in str(retry.value)) if at_the_scan else str(retry.value).startswith('recording ')
		if at_the_limit:
			# the oldest version went. the remedy is the state's above
			assert not at_the_scan and committed_versions(longer) == versions[1:]
			return
		assert committed_versions(longer) == versions
	# the remedy: the vault's path as short as before. the oracle reads every version by path again; after a hand's removal it stays aside, as
	# the hand moved the folder's time in the versions that share it, which the batch's record gives back
	if state != 'after_a_removal_by_hand':
		monkeypatch.setattr(rv, 'do_backup', oracle)
	capsys.readouterr()
	versions = as_daemon(job, (target + '/', folder))
	# the rename put the file at 4,096 bytes where the vault is spelled short: left out there with its line, as any entry a rename puts past
	assert len(versions) == 3 and version_folders(job) == versions and not_backed_up(capsys) == {moved: [LEFT_OUT]}
	assert listed(versions[-1], job, target) == [] and not tracked(job, rel) and not tracked(job, rel_of(job, moved))
	if state != 'after_a_removal_by_hand':
		# the version before keeps it, read by its path
		assert read(os.path.join(versions[-2], rel)) == 'kept'
	else:
		# the older versions hold nothing there still, as the hand left them: the remedy changed neither
		assert [entry_through(version, rel) for version in versions[:-1]] == [None, None]
	assert run_backup(job) == versions
	write(os.path.join(job.monitor, 'a'), 'a3')
	assert len(backup(job, ('a', 'modify'))) == 4


def test_a_vault_path_made_as_short_as_before_keeps_backing_up_an_entry_past_the_limit(job, monkeypatch, capsys):
	# pin: as above with nothing renamed: a file created beside the entry while the vault is spelled longer ( which fails where the vault's
	# links stop short of its path, XFS, and commits where they fit ), then the vault spelled as before: the file is in the newest version at
	# 4,095 bytes, read by its path, with no line, and its next change is backed up
	seed_monitor(job, {'a': 'a'})
	folder = deep_folder(job, 4095 - 101)
	file = os.path.join(folder, 'f' * 100)
	write(file, 'kept')
	run_backup(job)
	longer = spelled_longer(job, 1)
	oracle = rv.do_backup
	monkeypatch.setattr(rv, 'do_backup', view_truth._wrapped or rv.do_backup)
	write(os.path.join(job.monitor, 'a'), 'a1')
	capsys.readouterr()
	assert len(backup(longer, ('a', 'modify'))) == 2 and not_backed_up(capsys) == {file: [PAST]}
	write(os.path.join(folder, 's'), 's')
	if long_links_fit(job):
		assert len(backup(longer, (rel_of(job, os.path.join(folder, 's')), 'create'))) == 3
	else:
		with pytest.raises(rv.JobFailure, match='File name too long'):
			backup(longer, (rel_of(job, os.path.join(folder, 's')), 'create'))
		assert len(committed_versions(longer)) == 2
	monkeypatch.setattr(rv, 'do_backup', oracle)
	capsys.readouterr()
	versions = backup(job, (rel_of(job, os.path.join(folder, 's')), 'create'))
	assert version_folders(job) == versions and not_backed_up(capsys) == {} and tracked(job, rel_of(job, file))
	assert len(os.fsencode(os.path.join(versions[-1], rel_of(job, file)))) == 4095 and read(os.path.join(versions[-1], rel_of(job, file))) == 'kept'
	assert read(os.path.join(versions[-1], rel_of(job, folder), 's')) == 's'
	write(file, 'changed')
	versions = backup(job, (rel_of(job, file), 'modify'))
	assert read(os.path.join(versions[-1], rel_of(job, file))) == 'changed' and read(os.path.join(versions[-2], rel_of(job, file))) == 'kept'
	assert not_backed_up(capsys) == {}


def test_held_at_4096_a_vault_path_one_byte_shorter_holds_the_entry_again(job, monkeypatch, capsys):
	# pin: the older release's case ( held_at_4096_in_v10() ): the scan names the file, at 4,096 bytes in V10, and a file created beside it
	# fails where the vault's links stop short ( XFS ). The Vault Path given through a link one byte shorter, the batch commits, the file is
	# at 4,095 bytes in the newest version with no line, and its change is backed up
	oracle = rv.do_backup
	folder, file = held_at_4096_in_v10(job, monkeypatch)
	write(os.path.join(job.monitor, 'a'), 'a11')
	capsys.readouterr()
	assert len(backup(job, ('a', 'modify'))) == 12 and not_backed_up(capsys) == {file: [PAST]}
	sibling = os.path.join(folder, 's')
	write(sibling, 's')
	if long_links_fit(job):
		assert len(backup(job, (rel_of(job, sibling), 'create'))) == 13
	else:
		with pytest.raises(rv.JobFailure, match='File name too long'):
			backup(job, (rel_of(job, sibling), 'create'))
	before = len(committed_versions(job))
	link = job.vault[:-1]
	assert os.path.basename(link) and not os.path.lexists(link)
	os.symlink(job.vault, link)
	shorter = job._replace(vault=link, job_vault=os.path.join(link, job.job_name))
	monkeypatch.setattr(rv, 'do_backup', oracle)
	capsys.readouterr()
	write(file, 'changed')
	versions = backup(shorter, (rel_of(job, sibling), 'create'), (rel_of(job, file), 'modify'))
	assert len(versions) == before + 1 and version_folders(shorter) == versions and not_backed_up(capsys) == {}
	assert len(os.fsencode(os.path.join(versions[-1], rel_of(job, file)))) == 4095 and read(os.path.join(versions[-1], rel_of(job, file))) == 'changed'
	assert read(os.path.join(versions[-1], rel_of(job, sibling))) == 's' and tracked(shorter, rel_of(job, file))


@pytest.mark.parametrize('shorter_by', [1, 2])
def test_a_vault_path_made_shorter_right_before_a_digit_needs_one_byte_more(job, monkeypatch, capsys, shorter_by):
	# pin: why the reference says "and one more". A file at 4,095 bytes up to V7, a vault spelled one byte longer at V8, whose scan names it,
	# and the vault's path made shorter again right before the batch that writes V9. With the exact byte, that batch looks for no growth ( the
	# path it counts, V10's, is as long as the one V8's commit recorded under the longer spelling ), so the file is at 4,096 bytes in V10, past
	# the limit again and with no line; with one byte more it is at 4,095 there, read by its path, and a change in its folder commits
	seed_monitor(job, {'a': 'a'})
	folder = deep_folder(job, 4095 - 101)
	file = os.path.join(folder, 'f' * 100)
	write(file, 'kept')
	run_backup(job)
	for number in range(1, 8):
		write(os.path.join(job.monitor, 'a'), f'a{number}')
		backup(job, ('a', 'modify'))
	longer = spelled_longer(job, 1)
	monkeypatch.setattr(rv, 'do_backup', view_truth._wrapped or rv.do_backup)
	write(os.path.join(job.monitor, 'a'), 'a8')
	capsys.readouterr()
	assert len(backup(longer, ('a', 'modify'))) == 9 and not_backed_up(capsys) == {file: [PAST]}
	after = job
	if shorter_by == 2:
		link = job.vault[:-1]
		assert os.path.basename(link) and not os.path.lexists(link)
		os.symlink(job.vault, link)
		after = job._replace(vault=link, job_vault=os.path.join(link, job.job_name))
	calls = scans(monkeypatch)
	for number in (9, 10):
		write(os.path.join(job.monitor, 'a'), f'a{number}')
		versions = backup(after, ('a', 'modify'))
	assert len(versions) == 11 and calls == [] and not_backed_up(capsys) == {} and tracked(after, rel_of(job, file))
	assert len(os.fsencode(os.path.join(versions[-1], rel_of(job, file)))) == 4097 - shorter_by
	assert listed(versions[-1], after, folder) == ['f' * 100] and read_in(versions[-1], after, folder, 'f' * 100) == 'kept'
	if shorter_by == 2:
		write(os.path.join(folder, 's'), 's')
		versions = backup(after, (rel_of(job, os.path.join(folder, 's')), 'create'))
		assert len(versions) == 12 and read(os.path.join(versions[-1], rel_of(job, file))) == 'kept'


# ---- round 0.56.4, spec E2: a backup killed part way over an entry a version already holds past the limit


def everything_in(version):
	'''
	{the path of each entry below version: (its mtime, its text, None for a folder)}, as the version reads, its links followed, each reached through
	its folder's handle, as a path past the limit names nothing.
	'''
	found = {}
	for folder, folders, files, fd in os.fwalk(version, follow_symlinks=True):
		for name in folders + files:
			text = None
			if name in files:
				with open(os.open(name, os.O_RDONLY, dir_fd=fd), encoding='utf-8') as f:
					text = f.read()
			found[os.path.relpath(os.path.join(folder, name), version)] = os.stat(name, dir_fd=fd).st_mtime_ns, text
	return found


@pytest.mark.parametrize('held', ['file_spelled_longer', 'folder_past_a_digit', 'folder_at_the_limit'])
def test_a_batch_killed_at_any_step_goes_on_beside_an_entry_past_the_limit(job, monkeypatch, held):
	# FAILS on a draft of round 0.56.4: [file_spelled_longer] [folder_past_a_digit] 16 of the 24 kills stop the job, from the new version's folder to the commit: each later
	# start asks for the entry by its path ("cannot give back the folder times of <V>", a raw OSError, "cannot place the change list of <V>"). [folder_at_the_limit]
	# 4 of 24, the first of those lines: a folder of exactly 4,095 bytes, within the limit, asked for with a / after it. The newest version holds
	# the entry and the batch changes one file elsewhere. Killed before each of its steps, the next start's attempt commits, and every version held
	# before reads as it did, the entry and each entry's time too. The vault is put back from a copy for each kill
	# [file_spelled_longer] holds the row's record too: were it not kept past the limit, after 12 of the 24 kills the newest version's size would lack
	# the entry (but after the kill between the list's name and the commit, which has no record to keep), and after some of them a delete of the top
	# folder above the entry, made in place of the next batch, would end in "recording <folder> in <V> failed: [Errno 36] File name too long"
	seed_monitor(job, {'a': 'a'})
	folder = deep_folder(job, 4095 - 101 if held == 'file_spelled_longer' else 4095)
	rel = rel_of(job, folder)
	a = os.path.join(job.monitor, 'a')
	if held == 'file_spelled_longer':
		write(os.path.join(folder, 'f' * 100), 'kept ' * 20000)
		rel = os.path.join(rel, 'f' * 100)
	with monkeypatch.context() as patch:
		if held == 'folder_past_a_digit':
			as_0556(patch)
		run_backup(job)
		for number in range(1, 10 if held == 'folder_past_a_digit' else 2):
			write(a, f'a{number}')
			backup(job, ('a', 'modify'))
		if held == 'file_spelled_longer':
			job = spelled_longer(job, 10)
		# the version view oracle reads each version by path
		monkeypatch.setattr(rv, 'do_backup', view_truth._wrapped or rv.do_backup)
		write(a, 'a, the last one')
		newest = backup(job, ('a', 'modify'))[-1]
	if held == 'folder_past_a_digit':
		drop_rule_count(job)
	assert len(os.fsencode(os.path.join(newest, rel))) == {'file_spelled_longer': 4105, 'folder_past_a_digit': 4096, 'folder_at_the_limit': 4095}[held]
	# by relative paths: cp takes no path past the limit either
	subprocess.run(['cp', '-a', 'vault', 'template'], cwd=job.root, check=True)
	options = dict(only_sync_attributes=True, keep_n_versions=0)
	raw = [rv.ChangeEvent(time.monotonic(), False, 'modify', a, None)]
	def change_elsewhere():
		return run_do_backup(job, rv.change_events_to_backup_entries(deque(raw), job.monitor), options, touched=rv.touched_scopes(raw, job.monitor), matched_since=time.time_ns())
	def newest_size():
		newest = rv.list_versions(job.job_vault)[-1]
		return newest.size, newest.inodes
	def lags_behind_its_list():
		# a whole list waits in its private folder while the vault database names the version before: the next start lists the tree anew
		lists = rv.private_change_lists([entry.path for entry in os.scandir(job.job_vault) if entry.name.startswith(rv.WHOLE_LIST_FOLDER_PREFIX)], None, whole=True)
		manifest = rv.VaultManifest(job.job_vault)
		try:
			return any(not os.path.basename(path).startswith(manifest.recorded_version() + '--') for path in lists)
		finally:
			manifest.close()
	before = {version: everything_in(version) for version in committed_versions(job)}
	assert all(rel in found for found in before.values())
	write(a, 'changed')
	uncut = in_child(job, None, change_elsewhere, deadline=CHILD_ANSWER_SECONDS)
	assert uncut.committed is True and uncut.steps >= 20, uncut
	whole = newest_size()
	top = rel.split('/')[0]
	stopped, short, anew = {}, {}, []
	for point in range(1, uncut.steps + 1):
		shutil.rmtree(os.path.join(job.root, 'vault'))
		subprocess.run(['cp', '-a', 'template', 'vault'], cwd=job.root, check=True)
		assert in_child(job, point, change_elsewhere, deadline=CHILD_ANSWER_SECONDS).killed
		lags = lags_behind_its_list()
		again = retry(job, options=options)
		if again.error is not None:
			stopped[point] = again.error.strip().splitlines()[-1].partition('/')[0]
			continue
		versions = committed_versions(job)
		assert version_folders(job) == versions and len(versions) == len(before) + 1, point
		now = {version: everything_in(version) for version in versions}
		assert now[versions[-1]]['a'][1] == 'changed' and rel in now[versions[-1]], point
		assert {version: now[version] for version in before} == before, point
		if lags:
			anew.append(point)
		elif newest_size() != whole:
			short[point] = newest_size()
		# the top folder above the entry deleted in the source, and put back with the monitored root's times as they were
		root_times = os.stat(job.monitor)
		os.rename(os.path.join(job.monitor, top), os.path.join(job.root, 'aside'))
		try:
			backup(job, (top + '/', 'delete'))
		except rv.JobFailure as failure:
			stopped[point] = 'delete: ' + str(failure).partition('/')[0]
		else:
			assert {version: everything_in(version) for version in now} == now, point
		os.rename(os.path.join(job.root, 'aside'), os.path.join(job.monitor, top))
		os.utime(job.monitor, ns=(root_times.st_atime_ns, root_times.st_mtime_ns))
	assert stopped == {}, f'{len(stopped)} of {uncut.steps} kills stop the job'
	assert short == {} and len(anew) <= 1, (whole, short, anew)


def test_the_walks_count_nothing_of_an_entry_past_the_limit(job):
	# FAILS on a draft of round 0.56.4: "[Errno 36] File name too long" at the first walk, measure_previous() (each of the three raises it). Two version folders, each with a
	# file and a folder holding one past the limit, made through their folder's handle: every sum is the one of the same folders without them. The
	# file's row in the vault database has no record, which is what makes tree_totals() look
	folder = rel_of(job, deep_folder(job, 4000))
	previous, tree = versions = [os.path.join(job.job_vault, f'V{number}--2021-01-01_00-00-00_-0800') for number in (0, 1)]
	for version in versions:
		os.makedirs(os.path.join(version, folder))
		write(os.path.join(version, folder, 'own'), 'own')
	os.link(os.path.join(tree, folder, 'own'), os.path.join(previous, folder, 'shared'))
	folders = [folder[:at] + '/' for at in range(1, len(folder) + 1) if folder[at:at + 1] in ('', '/')]
	manifest = tracked_manifest(job.job_vault, tree, files=[os.path.join(folder, 'own')], folders=folders)
	try:
		def figures():
			return rv.measure_previous(previous, tree), rv.measure_version(tree, set()), rv.tree_totals(manifest, tree)
		without = figures()
		assert without[0] == without[1] == without[2]
		past_file, past_folder = 'f' * 100, 'g' * 100
		for version in versions:
			fd = os.open(os.path.join(version, folder), os.O_RDONLY | os.O_DIRECTORY)
			try:
				os.mkdir(past_folder, dir_fd=fd)
				for name in (past_file, os.path.join(past_folder, 'x')):
					with open(os.open(name, os.O_WRONLY | os.O_CREAT, dir_fd=fd), 'w', encoding='utf-8') as f:
						f.write('past')
			finally:
				os.close(fd)
		manifest.begin()
		manifest.add(os.path.join(folder, past_file))
		manifest.commit()
		# its row is an inode, as every row is
		assert figures() == (without[0], without[1], (without[2][0], without[2][1] + 1))
		# passed over only where the caller says so: a roll-forward links again what the list names
		with pytest.raises(OSError) as failure:
			rv.give_back_folder_times(tree, manifest)
		assert failure.value.errno == errno.ENAMETOOLONG
		assert rv.give_back_folder_times(tree, manifest, True) == [*folders, os.path.join(folder, 'own')]
	finally:
		manifest.close()


def test_a_scan_says_nothing_of_entries_past_the_limit_in_a_vault_copied_to_a_longer_path(job, monkeypatch, capsys):
	# FAILS on a draft of round 0.56.4: a WARNING that a folder cannot be read, as the walk of the newest version lists the folder past the limit by its path; and where the look at that version takes
	# an entry that no call reaches for one that is gone: a WARNING that counts it. Its rows stay as they are, and no version is made
	seed_monitor(job, {'a': 'a'})
	folder = deep_folder(job, 4095 - 101)
	os.mkdir(os.path.join(folder, 'e' * 100))
	os.symlink('text', os.path.join(folder, 'l' * 100))
	monkeypatch.setattr(rv, 'do_backup', view_truth._wrapped or rv.do_backup)
	run_backup(job)
	longer = job.vault + 'x' * 10
	# by relative paths, as cp takes no path past the limit
	subprocess.run(['cp', '-a', 'vault', os.path.basename(longer)], cwd=job.root, check=True)
	job = job._replace(vault=longer, job_vault=os.path.join(longer, job.job_name))
	made, rows = committed_versions(job), []
	for _ in range(2):
		manifest = rv.VaultManifest(job.job_vault)
		rows.append(manifest.conn.execute('SELECT path, kind, size, mtime_ns, hash, link FROM entries ORDER BY path').fetchall())
		manifest.close()
		if len(rows) == 1:
			capsys.readouterr()
			assert run_backup(job) == made
			out = capsys.readouterr().out
			assert 'cannot be read' not in out and ' gone from ' not in out
	assert rows[0] == rows[1]


def past_limit_entry(job, monkeypatch, kind):
	'''
	V0 and V1 of a deep folder holding an entry of kind at 4,095 bytes in the vault, V1 a change of a file beside it, then the vault
	spelled 10 bytes longer: (the job so, the job as it was, the entry's rel). Each version's path of the entry is past the limit.
	'''
	monkeypatch.setattr(rv, 'do_backup', view_truth._wrapped or rv.do_backup)
	seed_monitor(job, {'a': 'a'})
	folder = deep_folder(job, 4095 - 101)
	entry = os.path.join(folder, kind[0] * 100)
	if kind == 'file':
		write(entry, 'kept')
	else:
		os.mkdir(entry)
	beside = os.path.join(folder, 's')
	write(beside, 's1')
	run_backup(job)
	write(beside, 's2')
	backup(job, (rel_of(job, beside), 'modify'))
	return spelled_longer(job, 10), job, rel_of(job, entry)


def history_command(job, capsys, path):
	'''The history command of path for job, its rule written: (exit code, stdout's lines, stderr).'''
	write_rule(job)
	capsys.readouterr()
	code = rv.run_command(['history', path, '--rule', job.rule_path, '--state_dir', os.path.join(job.root, 'state')])
	captured = capsys.readouterr()
	return code, captured.out.splitlines(), captured.err


def past_the_limit(path, number):
	return rv.shown(f'Warning: the path of {path} in V{number} is past the limit of 4,095 bytes, where no look reaches: a version that holds it there reads as one '
		'without it, and a shorter path of the vault shows it')


@pytest.mark.parametrize('held', ['by_each_version', 'by_none', 'by_older_ones_within_the_limit'])
def test_history_and_restore_of_a_path_past_the_limit_say_that_no_look_reaches_it(job, monkeypatch, capsys, held):
	# FAILS on a draft of round 0.56.4: no word of it: "was never backed up", of a file that V0 and V1 hold as of one left out for its path; and, where an older release crossed a
	# digit with a file, history lists it deleted and a restore takes an older copy, though the newest version holds a newer one past the limit
	if held == 'by_older_ones_within_the_limit':
		monkeypatch.setattr(rv, 'do_backup', view_truth._wrapped or rv.do_backup)
		with monkeypatch.context() as patch:
			as_0556(patch)
			_, path = nine_versions(job, with_file=True)
			write(path, 'newer')
			backup(job, (rel_of(job, path), 'modify'))
			write(os.path.join(job.monitor, 'a'), 'a10')
			backup(job, ('a', 'modify'))
		drop_rule_count(job)
	else:
		job, _, rel = past_limit_entry(job, monkeypatch, 'file')
		path = os.path.join(job.monitor, rel)
		if held == 'by_none':
			path = os.path.join(os.path.dirname(path), 'n' * 100)
			write(path, 'new')
			backup(job, (rel_of(job, path), 'create'))
	warning = past_the_limit(path, rv.list_versions(job.job_vault)[-1].number)
	code, lines, stderr = history_command(job, capsys, path)
	assert (code, stderr) == (0, warning + '\n'), (code, lines, stderr)
	assert (lines[1:] == [rv.shown(f'{path} was never backed up')]) == (held != 'by_older_ones_within_the_limit'), lines
	out = os.path.join(job.root, 'o')
	os.mkdir(out)
	code, stdout, stderr = restore_command(job, capsys, path, out, '--at', '2100-01-01')
	assert stderr.splitlines()[0] == warning, (code, stdout, stderr)
	assert (code, os.listdir(out)) == ((0, ['f' * 100]) if held == 'by_older_ones_within_the_limit' else (rv.EXIT_USAGE, [])), (code, stdout, stderr)


def test_restore_of_a_folder_above_an_entry_past_the_limit_fails_it_until_the_vaults_path_is_shorter(job, monkeypatch, capsys):
	# FAILS on a draft of round 0.56.4: "is not in V1--..." and no more, though V1 lists it. The folder keeps its marker, so the same restore through a shorter link
	# copies it
	job, short, rel = past_limit_entry(job, monkeypatch, 'file')
	top = rel.split('/')[0]
	out = os.path.join(job.root, 'o')
	os.mkdir(out)
	code, stdout, stderr = restore_command(job, capsys, os.path.join(job.monitor, top), out, '--version', '1')
	newest = os.path.basename(committed_versions(job)[1])
	assert code == rv.EXIT_COMMAND_FAILED and rv.shown(f'FAILED {rel}: not in V1: {rel} is not in {newest}, but its path in the vault is past the limit of 4,095 bytes, where no look reaches: a shorter path of the vault shows whether it is there') in stdout.splitlines(), (code, stdout, stderr)
	code, stdout, stderr = restore_command(short, capsys, os.path.join(short.monitor, top), out, '--version', '1')
	assert (code, stderr) == (0, '') and read(os.path.join(out, rel)) == 'kept', (code, stdout, stderr)


@pytest.mark.parametrize('kind', ['folder', 'link'])
def test_a_lost_database_with_no_staging_folder_scans_past_a_folder_or_link_past_the_limit(job, monkeypatch, capsys, kind):
	# FAILS on a draft of round 0.56.4: with no layout in the database and no staging folder, first_version_link() lists the folder past the limit, or reads
	# the link there, by its path: every scan fails, "cannot read <path> to tell the layout of <job vault>"
	monkeypatch.setattr(rv, 'do_backup', view_truth._wrapped or rv.do_backup)
	seed_monitor(job, {'a': 'a'})
	folder = deep_folder(job, 4095 - 101)
	if kind == 'folder':
		os.mkdir(os.path.join(folder, 'g' * 100))
	else:
		os.symlink('text', os.path.join(folder, 'l' * 100))
	run_backup(job)
	job = spelled_longer(job, 10)
	os.remove(os.path.join(job.job_vault, rv.MANIFEST_FILE_NAME))
	shutil.rmtree(os.path.join(job.job_vault, rv.STAGING_NAME), ignore_errors=True)
	capsys.readouterr()
	assert len(run_backup(job)) == 1
	assert 'to tell the layout' not in capsys.readouterr().out


@pytest.mark.parametrize('kind', ['file', 'folder'])
def test_a_full_comparison_compares_no_attributes_of_an_entry_past_the_limit(job, monkeypatch, capsys, kind):
	# FAILS on a draft of round 0.56.4: a change of the entry's ctime alone (a chmod to the same mode) has the comparison read its attributes in the vault by
	# its path: "Error comparing <path>: [Errno 36] ..." and then "NOT BACKED UP: <path>: ...; left out of this version", though the version
	# holds it
	job, _, rel = past_limit_entry(job, monkeypatch, kind)
	run_backup(job)
	versions = committed_versions(job)
	path = os.path.join(job.monitor, rel)
	os.chmod(path, stat.S_IMODE(os.lstat(path).st_mode))
	capsys.readouterr()
	assert run_backup(job) == versions
	out = capsys.readouterr().out
	assert 'Error comparing' not in out and 'left out of this version' not in out, out


# ---- round 0.55.9, spec section 5: a name longer than the vault's filesystem takes is left out (Task 1: the reported limit's rule)


# the cause in the name rule's NOT BACKED UP line on name_limited_vault() as it starts, and at a reported limit of 50
LIMIT_LINE = "a name in its path is longer than the limit of 100 the vault's filesystem reports"
LIMIT_50_LINE = "a name in its path is longer than the limit of 50 the vault's filesystem reports"
# the cause in the line of a name the vault's probe alone refused ([Q55]): no figure
PROBE_LINE = "the vault's filesystem refused a name in its path (File name too long)"
# the two setups the name rule's tests run in (spec 5): 'limit', name_limited_vault() refusing past 100 and reporting 100, its long names 101
# bytes, probed and left out with the reported limit's line; and 'probe', test 10's [Q48] vault (refusing past 100, reporting 50), its long
# names 60 bytes, probed and backed up as on 0.55.8, with no line, so a door that leaves a name out by the reported limit alone fails there.
# Each test's FAILS line says how 0.55.8 fails in 'limit'; in 'probe' 0.55.8 asks no probe, so each case fails there by its probe count at
# the latest, and Task 1's base leaves the long names out
SETUPS = ('limit', 'probe')
# each setup's (the limit name_limited_vault() reports, the byte count of its long names), set where each test sets up
SIZES = {'limit': (100, 101), 'probe': (50, 60)}


def is_utf8(name:bytes) -> bool:
	'''Whether name's bytes are valid UTF-8, as a filesystem that stores names in UTF-16 (NTFS) can store them.'''
	try:
		name.decode('utf-8')
	except UnicodeDecodeError:
		return False
	return True


# the device names NTFS mounted with windows_names refuses, alone or before the first dot of a name, in any case
WINDOWS_DEVICES = {'CON', 'PRN', 'AUX', 'NUL', *(f'COM{n}' for n in range(1, 10)), *(f'LPT{n}' for n in range(1, 10))}
# round 0.56 (spec section 3): the classes of name ntfs3 mounted with windows_names and ntfs-3g with -o windows_names refuse at a create, a mkdir,
# a symlink's name, a rename's target and a link's (EINVAL), as name_limited_vault()'s windows refuses them: {class: whether a name, a str, is of
# it}. The stand-in's own rules, written from the names the test VM measured (N1, 2026-12-09, and round 0.56's Step 0, 2026-12-13: each of the
# 31 control characters refused, measured at a name's end, and five of them at its start; none in the middle, which the 'control' rule below takes as
# refused too, as rv.WINDOWS_RESERVED's control class does, anywhere in the name; COM0, LPT0, COM¹, CONIN$, CLOCK$,
# a first dot or space, a.con, x-CON, CON1, COM10 and CONx taken), never from rv.WINDOWS_RESERVED, which the tests would then check against
# itself
WINDOWS_CLASSES = {
	# a reserved character, " * : < > ? \ |
	'character': lambda name: any(c in '"*:<>?\\|' for c in name),
	# a control character, 0x01 to 0x1F
	'control': lambda name: any('\x01' <= c <= '\x1f' for c in name),
	# a last space or dot
	'last': lambda name: name.endswith((' ', '.')),
	# a device name, alone or with an extension: what comes before the first dot is one, in any case
	'device': lambda name: name.split('.', 1)[0].upper() in WINDOWS_DEVICES,
}


def windows_refuses(windows, name) -> bool:
	'''Whether name_limited_vault()'s windows (False, True or a set of WINDOWS_CLASSES' names) refuses name, a str, for a class it is of.'''
	# a misspelt class would refuse nothing, and a test expecting a refusal would pass without it
	assert windows is True or windows is False or set(windows) <= set(WINDOWS_CLASSES), windows
	return bool(windows) and any(of(name) for kind, of in WINDOWS_CLASSES.items() if windows is True or kind in windows)


@pytest.fixture
def name_limited_vault(job, monkeypatch):
	'''
	The job's vault as a filesystem that takes names of up to refuse_over bytes and reports reported as its PC_NAME_MAX (0 or less as given:
	none), both 100 and settable by the test (SimpleNamespace(reported, refuse_over, not_utf8, disks, on_disks, refused, creates, job_vault),
	job_vault the job vault's absolute path). os.pathconf() answers reported for the job vault and every path under it. Every path-taking call
	the daemon makes on the job vault or under it raises ENAMETOOLONG for a path holding a name over refuse_over bytes, as ext4 refuses one past
	255, recorded as (call, path) in refused: each os function of ONE_PATH and TWO_PATHS (both of their paths), os.symlink()'s link,
	os.open() ('open', or 'open to write' with a flag that writes) and builtins.open() (the same two). Each os.open() with O_CREAT there is recorded in creates, as its path, refused or not. A batch's queued cp and rm go
	through multiCMD.AsyncExecutor.run_commands, which no os function reaches: a command with an argument at or under the job vault holding
	such a name fails as cp or rm would, "File name too long", recorded as ('command', path). A path relative to a dir_fd is taken from the
	folder the fd holds. Every other call goes to the function current at the fixture's setup, so a stand-in made before it (fake_pool's) still
	answers. For the new tests only: deep_folder()'s names of 200 bytes serve the others.
	not_utf8, None at the start and settable ([Q60]), is the errno every such call raises for a path holding a name whose bytes are not UTF-8,
	asked before the name's length, as NTFS answers a create of one (ntfs3 EINVAL, ntfs-3g EILSEQ, in the test VM on 2026-12-08: for a name of
	8 bytes in the Q60 test's step (a), and of 300 in E1's probe); None, such names are taken by their bytes, as ext4 takes them. disks, the
	paths of a fake pool's disks, empty at the start (pool_of_types() fills it) ([Q60]): each call the daemon makes at or under one is
	recorded in on_disks as (call, path), looks too, and goes on to the real function, never refused; os.pathconf() of a disk too, as ('pathconf',
	path), answered by the real function, not reported (the daemon asks the pool's limit once, of the job vault, never of a disk, so it is no look
	disk_writes() leaves out).
	windows, False at the start and settable (round 0.56, spec section 3): True refuses, with EINVAL, a name of any class of WINDOWS_CLASSES, as
	ntfs3 mounted with windows_names and ntfs-3g with -o windows_names do; a set of those classes' names ({'character'}, {'device'}, ...)
	refuses a name of those alone. Only a call that makes the name refuses it, as NTFS does (N1 and Step 0 measured a create, a mkdir, a
	symlink, a link and a rename onto the name): a create (os.open() with O_CREAT, a cp command's last path argument, the name it makes, and
	builtins.open() in a write mode, 'w', 'a' or 'x': a builtins.open() write of an existing reserved name is refused too, which nothing
	measured, while os.open() with a write flag and no O_CREAT on one passes), a mkdir, a symlink's own name, and the
	target of a rename, a replace or a link; the name made is the path's last, asked after not_utf8 and the length, as a longer name is
	refused for its length first. No lookup (lstat, stat, readlink, listdir, os.open without O_CREAT) is refused, so an absent reserved name
	reads as ENOENT, which no step measured before the VM gate's (Task 24 item: ntfs3 and ntfs-3g with windows_names answer ENOENT there, not
	EINVAL). A create under a fake pool's disk is never refused, whatever windows says (the disks' calls are recorded and go on to the real
	function). False, no name is refused for its class.
	writes_only, False at the start and settable (round 0.56, spec section 4: a name a version holds, which ntfs3 serves behind the mount, as
	it stays readable and removable there, spec section 3, and a pool serves from the disk that holds it): with it, a refused name (one
	not_utf8, refuse_over or windows refuses, as above) is refused only by a call that makes a name: a create (os.open() with O_CREAT,
	builtins.open() making a file, a cp command's last path argument), a mkdir, a symlink, by its own path or, with not_utf8, by a text holding
	a name that is not UTF-8 (NTFS keeps a link's text in UTF-16, VM probes 2; a text holding a reserved name is taken, N1, and a text is no
	name a length limit counts), which raises with the text as filename and the link's path as filename2, as os.symlink() reports them, and,
	off a pool (disks empty), a link onto the name, which the vault's own filesystem makes (no run measured a link to a name that is not UTF-8
	on NTFS; the daemon links no refused name off a pool, held names being a pool's). So for a create, a cp command's destination on an executor
	and a link off a pool the stand-in is at least as strict as a disk, and a later test that reaches one of them cannot pass falsely (round
	0.56.1 spec section 14); a rename or a replace onto a refused name is not among them, as below. A cp run by multiCMD's own module-level
	run_command() (link_or_copy()'s copy after a refused hard link, cp_af_copy_path() with no executor) is not seen at all, and no cp of the
	daemon's here gets a refused name: cp_af_copy_path() writes under partial_copy_path(), a name of 54 bytes of its own, which the limit of 100
	does not refuse, and the mkdir of a folder with a refused name is refused first (a container run of round 0.56.1's Task 16 fix: an
	executor's run_command() of a cp into a refused name was refused, multiCMD.run_command()'s was not, a queued copy to a refused name was
	not refused at the cp, one into a folder of one failed at its mkdir); the file's own name is placed by a rename, which passes as above.
	link_or_copy() copies only after a link answers one of NO_HARD_LINK_ERRNOS, which none of the stand-in's refusals is, so they raise
	before its copy (a later stand-in that answered EXDEV or EPERM for a link onto a refused name would send the copy through the unseen
	module-level cp).
	Every look and removal passes, and so do an rm command,
	a cp's source, a link on a pool (the fake's model of a pool's link, which lands on the source's disk, the one holding the name:
	test_a_held_name_past_a_fallen_limit's pin rests on it), and a rename or a replace, but for
	rename_onto: None, or a list of errnos, one for each rename or replace onto a
	refused name in order, which raises it as os.rename() reports it, then none (so off a pool [EINVAL] refuses exchange_in()'s second rename and
	lets its undo, a rename onto the same name, through; [EINVAL, EINVAL] refuses both; on a pool the first rename onto the name is
	exchange_in()'s inside staging, round 0.56.2 spec section 10, which [EINVAL] refuses). link_reserved, False at the start: a link onto a name windows
	refuses answers EINVAL, as N1 measured. no_exchange, False at the start: rv.rename_exchange() answers EINVAL for a path at or under the job
	vault or a disk of a fake pool (held() takes both), as ntfs3 does (exchanged() reads it as no such call, and the writer takes two renames).
	readlink_slashes, False at the start and settable (round 0.56.1, spec section 3): with it, os.readlink() of a path at or under the job vault
	answers its text with each backslash as a slash, as ntfs3 reads a link's text back, with and without windows_names (V-R1: three texts
	holding backslashes, one of the forward form ../V1--x/a then a backslash then b, each read back with slashes in their place), so the
	vault's own link to a name holding a backslash (the hand-over's forward link, an unfold's) no longer reads as its forward text. It wraps
	the os.readlink() current once the stand-ins above are set (this fixture's own among them), and changes no other call.
	no_backslash, False at the start and settable: with it every call not_utf8 would refuse, a look too, raises EINVAL for a path holding a
	name with a backslash, as the kernel's SMB client answers on a mount without posix (check_name(), fs/smb/client/dir.c, read in 7.0).
	'''
	top = os.path.abspath(job.job_vault)
	vault = SimpleNamespace(reported=100, refuse_over=100, not_utf8=None, windows=False, disks=[], on_disks=[], refused=[], creates=[], job_vault=top,
		writes_only=False, rename_onto=None, link_reserved=False, no_exchange=False, readlink_slashes=False, no_backslash=False)
	real_readlink = os.readlink

	def held(path, dir_fd=None):
		# path as an absolute str when it is the job vault or under it, or a disk of disks or under it; None for an fd (or None), or a path
		# elsewhere
		if not isinstance(path, (str, bytes, os.PathLike)):
			return None
		path = os.fsdecode(path)
		if dir_fd is not None and not path.startswith('/'):
			try:
				path = os.path.join(real_readlink(f'/proc/self/fd/{dir_fd}'), path)
			except OSError:
				return None
		path = os.path.abspath(path)
		return path if any(path == root or path.startswith(root + '/') for root in (top, *vault.disks)) else None

	def refusal(at, makes):
		# the errno a call at at (absolute) is refused with, or None: as ext4 refuses a name past its limit, for a path at or under the job
		# vault with a name too long; first, with not_utf8, as NTFS refuses a name it cannot store; then, for a call that makes the path's last
		# name (makes), with windows, as NTFS with windows_names refuses a name of a class it reserves
		names = os.fsencode(at).split(b'/')
		if vault.no_backslash and '\\' in at:
			return errno.EINVAL
		if vault.not_utf8 is not None and not all(is_utf8(name) for name in names):
			return vault.not_utf8
		if any(len(name) > vault.refuse_over for name in names):
			return errno.ENAMETOOLONG
		if makes and windows_refuses(vault.windows, os.path.basename(at)):
			return errno.EINVAL
		return None

	def on_disk(call, at) -> bool:
		# at or under a disk of a fake pool: recorded, and never refused
		if any(at == disk or at.startswith(disk + '/') for disk in vault.disks):
			vault.on_disks.append((call, at))
			return True
		return False

	def refuse(call, path, dir_fd=None, makes=False):
		# the call refused as refusal() says, at or under the job vault; with writes_only, only a call that makes a name. At or under a disk of
		# a fake pool, recorded and never refused
		at = held(path, dir_fd)
		if at is None or on_disk(call, at) or (vault.writes_only and not makes):
			return at
		code = refusal(at, makes)
		if code is not None:
			vault.refused.append((call, at))
			raise OSError(code, os.strerror(code), path)
		return at

	def onto(call, src, dst, dir_fd=None):
		# writes_only's rename, replace or link: a rename or a replace onto a refused name takes rename_onto's next errno, a link onto a name
		# windows refuses EINVAL with link_reserved; off a pool (no disks) a link onto a refused name is refused as a create is, as the vault's
		# filesystem makes the name (round 0.56.1 spec section 14: the stand-in at least as strict as the real thing); else it passes, as a held
		# name is served from the disk that holds it, and on a pool a link lands on the source's disk
		at = held(dst, dir_fd)
		if at is None or on_disk(call, at):
			return
		code = None
		if call == 'link':
			if vault.link_reserved and windows_refuses(vault.windows, os.path.basename(at)):
				code = errno.EINVAL
			elif not vault.disks:
				code = refusal(at, True)
		elif vault.rename_onto and refusal(at, True) is not None:
			code = vault.rename_onto.pop(0)
		if code is not None:
			vault.refused.append((call, at))
			raise OSError(code, os.strerror(code), src, None, dst)

	def one_path(name):
		real = getattr(os, name)
		def stand_in(*args, **kwargs):
			refuse(name, args[0] if args else kwargs.get('path', '.'), kwargs.get('dir_fd'), makes=name == 'mkdir')
			return real(*args, **kwargs)
		monkeypatch.setattr(os, name, stand_in)

	def two_paths(name):
		real = getattr(os, name)
		def stand_in(src, dst, *args, **kwargs):
			if vault.writes_only:
				onto(name, src, dst, kwargs.get('dst_dir_fd'))
			else:
				refuse(name, src, kwargs.get('src_dir_fd'))
				refuse(name, dst, kwargs.get('dst_dir_fd'), makes=True)
			return real(src, dst, *args, **kwargs)
		monkeypatch.setattr(os, name, stand_in)

	for name in ONE_PATH:
		one_path(name)
	for name in TWO_PATHS:
		two_paths(name)
	current_readlink = os.readlink
	def readlink(path, *args, **kwargs):
		# with readlink_slashes, a text read at or under the job vault as ntfs3 gives it back: each backslash a slash
		text = current_readlink(path, *args, **kwargs)
		if vault.readlink_slashes:
			at = held(path, kwargs.get('dir_fd'))
			if at is not None and (at == top or at.startswith(top + '/')):
				return text.replace(b'\\', b'/') if isinstance(text, bytes) else text.replace('\\', '/')
		return text
	monkeypatch.setattr(os, 'readlink', readlink)
	real_symlink = os.symlink
	def symlink(src, dst, *args, **kwargs):
		# the link's own path: its text is no path the vault looks up; with writes_only, its text too where not_utf8 refuses it
		if vault.writes_only:
			at = held(dst, kwargs.get('dir_fd'))
			if at is not None and not on_disk('symlink', at):
				code = refusal(at, True)
				if code is None and vault.not_utf8 is not None and not is_utf8(os.fsencode(src)):
					code = vault.not_utf8
				if code is not None:
					vault.refused.append(('symlink', at))
					raise OSError(code, os.strerror(code), src, None, dst)
		else:
			refuse('symlink', dst, kwargs.get('dir_fd'), makes=True)
		return real_symlink(src, dst, *args, **kwargs)
	monkeypatch.setattr(os, 'symlink', symlink)
	real_open = os.open
	def os_open(path, flags, *args, **kwargs):
		# a create is recorded before its refusal, so a refused one is in creates too
		at = held(path, kwargs.get('dir_fd'))
		if at is not None and flags & os.O_CREAT:
			vault.creates.append(at)
		writes = flags & (os.O_WRONLY | os.O_RDWR | os.O_CREAT | os.O_TRUNC | os.O_APPEND)
		refuse('open to write' if writes else 'open', path, kwargs.get('dir_fd'), makes=bool(flags & os.O_CREAT))
		return real_open(path, flags, *args, **kwargs)
	monkeypatch.setattr(os, 'open', os_open)
	real_builtin_open = builtins.open
	def builtin_open(file, mode='r', *args, **kwargs):
		refuse('open to write' if any(c in mode for c in 'wax+') else 'open', file, makes=any(c in mode for c in 'wxa'))
		return real_builtin_open(file, mode, *args, **kwargs)
	monkeypatch.setattr(builtins, 'open', builtin_open)
	real_pathconf = os.pathconf
	def pathconf(path, name):
		at = held(path)
		if name in ('PC_NAME_MAX', os.pathconf_names['PC_NAME_MAX']) and at is not None:
			if any(at == disk or at.startswith(disk + '/') for disk in vault.disks):
				# the job vault's limit is the pool's, never asked of a disk: recorded, as a call no look is, and answered by the real function
				vault.on_disks.append(('pathconf', at))
				return real_pathconf(path, name)
			return vault.reported
		return real_pathconf(path, name)
	monkeypatch.setattr(os, 'pathconf', pathconf)
	real_run_commands = rv.multiCMD.AsyncExecutor.run_commands
	def refused_command(command):
		# a cp or an rm of a path the vault refuses fails as it would, with its own words on stderr; a cp's last path argument is the name it
		# makes, refused as os.open() refuses one with O_CREAT (round 0.56.1 spec section 14: with writes_only a cp making a refused name went
		# through); with writes_only refuse() raises for no other (only a call that makes a name does), and still records one at or under a pool
		# disk (final review, t13-1: an early return for writes_only lost that record)
		if isinstance(command, str):
			return command
		paths = [arg for arg in command if isinstance(arg, str) and arg.startswith('/')]
		for number, arg in enumerate(paths):
			try:
				refuse('command', arg, makes='cp' in command and number == len(paths) - 1)
			except OSError as e:
				said = f"rm: cannot remove '{arg}'" if 'rm' in command else f"cp: cannot create regular file '{arg}'"
				return ['sh', '-c', 'printf "%s\\n" "$1" >&2; exit 1', 'sh', f'{said}: {e.strerror}']
		return command
	def run_commands(self, commands, *args, **kwargs):
		return real_run_commands(self, [refused_command(command) for command in commands], *args, **kwargs)
	monkeypatch.setattr(rv.multiCMD.AsyncExecutor, 'run_commands', run_commands)
	real_exchange = rv.rename_exchange
	def rename_exchange(a, b):
		if vault.no_exchange and (held(a) is not None or held(b) is not None):
			raise OSError(errno.EINVAL, os.strerror(errno.EINVAL), a, None, b)
		return real_exchange(a, b)
	monkeypatch.setattr(rv, 'rename_exchange', rename_exchange)
	return vault


def lines_of(*paths, cause=LIMIT_LINE) -> dict:
	'''name_lines() as it reads the name rule's line of each path.'''
	return {rv.shown(path): cause for path in paths}


def watched(job, *events, **options):
	'''
	One batch as the daemon runs it, of the events given as (event, path) or (event, path, source), a folder's path ending with /, in order: its
	entries from the raw events, as the watcher gives them (the events' times from now on, a thousandth of a second apart), verified at the
	places they touched (touched_scopes()).
	'''
	now = time.monotonic()
	raw = [rv.ChangeEvent(now + i * 0.001, event[1].endswith('/'), event[0], event[1].rstrip('/'), event[2].rstrip('/') if len(event) > 2 else None)
		for i, event in enumerate(events)]
	return run_backup(job, rv.change_events_to_backup_entries(deque(raw), job.monitor), touched=rv.touched_scopes(raw, job.monitor), **options)


def version_names(job, number) -> list:
	'''The rels of every entry the job's version of number reads (read_view(), the oracle's), sorted.'''
	folder = next(os.path.basename(path) for path in committed_versions(job) if rv.vault_version_number(os.path.basename(path)) == number)
	return sorted(rel for rel in read_view(job.job_vault, folder) if rel)


def history_of(job, path) -> list:
	'''[(version number, event)] of path's history (a folder's path ending with /), newest first, as the history command reads it.'''
	read = rv.folder_history if path.endswith('/') else rv.file_history
	return [(row.version.number, row.event) for row in read(job.job_vault, rv.list_versions(job.job_vault), job.monitor, rel_of(job, path.rstrip('/')))]


@pytest.mark.parametrize('setup', SETUPS)
def test_a_first_version_with_a_long_named_file_and_folder(job, name_limited_vault, capsys, setup):
	# FAILS ('limit'; 'probe': see SETUPS): 0.55.8 fails V0 with a traceback ending OSError: [Errno 36] File name too long (kind_at() of the
	# file's copy, or os.makedirs() of the folder, whichever the walk meets first): the first version's walk takes every name in. Each long
	# name is probed once: in 'limit' both are left out, one line each, with no history; in 'probe' both are backed up, with no line
	name_limited_vault.reported, size = SIZES[setup]
	seed_monitor(job, {'a.txt': 'a'})
	long_file = os.path.join(job.monitor, 'f' * size)
	write(long_file, 'f')
	long_folder = os.path.join(job.monitor, 'L' * size)
	os.mkdir(long_folder)
	write(os.path.join(long_folder, 'x'), 'x')
	capsys.readouterr()
	versions = run_backup(job)
	if setup == 'limit':
		assert version_names(job, 0) == ['a.txt'] and name_lines(capsys, name_limited_vault) == lines_of(long_file, long_folder)
		assert history_of(job, long_file) == [] and history_of(job, long_folder + '/') == []
	else:
		assert version_names(job, 0) == sorted(['a.txt', 'f' * size, 'L' * size, 'L' * size + '/x']) and name_lines(capsys, name_limited_vault) == {}
		assert read(os.path.join(versions[-1], 'f' * size)) == 'f' and read(os.path.join(versions[-1], 'L' * size, 'x')) == 'x'
	assert probes(name_limited_vault) == sorted(['f' * size, 'L' * size])


@pytest.mark.parametrize('setup', SETUPS)
def test_a_batch_whose_only_change_is_a_long_named_file(job, name_limited_vault, capsys, setup):
	# FAILS ('limit'; 'probe': see SETUPS): 0.55.8 fails each attempt with "cannot look at <path> in the version: File name too long; ...".
	# In 'limit' the check before the hand-over drops it with its line, no version is made, and the comparison of the places it touched finds
	# it again, with no second line; in 'probe' it is backed up, with no line
	name_limited_vault.reported, size = SIZES[setup]
	seed_monitor(job, {'a.txt': 'a'})
	versions = run_backup(job)
	assert probes(name_limited_vault) == []
	long_file = os.path.join(job.monitor, 'f' * size)
	write(long_file, 'f')
	counter = header_counter(job.job_vault)
	capsys.readouterr()
	if setup == 'limit':
		assert watched(job, ('create', long_file)) == versions
		assert header_counter(job.job_vault) == counter and name_lines(capsys, name_limited_vault) == lines_of(long_file)
	else:
		versions = watched(job, ('create', long_file))
		assert len(versions) == 2 and version_names(job, 1) == ['a.txt', 'f' * size] and read(os.path.join(versions[-1], 'f' * size)) == 'f'
		assert name_lines(capsys, name_limited_vault) == {}
	assert probes(name_limited_vault) == ['f' * size]


@pytest.mark.parametrize('setup', SETUPS)
def test_a_long_named_file_beside_a_sibling_change(job, name_limited_vault, monkeypatch, capsys, setup):
	# FAILS ('limit'; 'probe': see SETUPS): 0.55.8 fails each attempt with "cannot look at <path> in the version: File name too long; ...".
	# In 'limit' the sibling alone is backed up and the long file has its line, the estimate charging nothing for it; in 'probe' both are
	# backed up and charged, with no line. The version records the batch's own matched time: the name's line is no plain path in reported
	name_limited_vault.reported, size = SIZES[setup]
	seed_monitor(job, {'a.txt': 'a'})
	run_backup(job, matched_since=1)
	long_file = os.path.join(job.monitor, 'f' * size)
	with open(long_file, 'wb') as f:
		f.write(b'f' * (1 << 20))
	sibling = os.path.join(job.monitor, 'a.txt')
	write(sibling, 'a2')
	# the 'probe' setup's long file is backed up, and charged as the sibling is
	charged = [sibling] if setup == 'limit' else [sibling, long_file]
	expected = (sum(rv.vault_charge(os.lstat(path), os.statvfs(job.job_vault).f_frsize) for path in charged), len(charged))
	estimates = []
	real = rv.get_backup_size_inode
	monkeypatch.setattr(rv, 'get_backup_size_inode', lambda *args, **kwargs: estimates.append(real(*args, **kwargs)) or estimates[-1])
	capsys.readouterr()
	versions = watched(job, ('modify', sibling), ('create', long_file), matched_since=2)
	assert len(versions) == 2 and version_names(job, 1) == sorted(rel_of(job, path) for path in charged) and read(os.path.join(versions[-1], 'a.txt')) == 'a2'
	assert estimates == [expected] and matched(job) == (os.path.basename(versions[-1]), 2)
	assert name_lines(capsys, name_limited_vault) == (lines_of(long_file) if setup == 'limit' else {})
	assert probes(name_limited_vault) == ['f' * size]


@pytest.mark.parametrize('setup', SETUPS)
def test_a_short_name_renamed_long_and_back(job, name_limited_vault, monkeypatch, capsys, setup):
	# FAILS ('limit'; 'probe': see SETUPS): 0.55.8 fails each attempt with "cannot look at <path> in the version: File name too long; ..." at
	# the rename's target. In 'limit', renamed long, the new version lacks the file and the version before keeps it, with its line, and
	# renamed back it is copied in, with none; in 'probe' it is renamed in place both ways, with no line
	name_limited_vault.reported, size = SIZES[setup]
	seed_monitor(job, {'a.txt': 'a', 's': 's'})
	run_backup(job)
	# the copies each batch runs: in the 'probe' setup none, as on 0.55.8, which renames the file in place both ways, so a test of whether a
	# move is renamed (renamed_in_place()) that refused the long name by the reported limit alone, which costs a copy and no change in the
	# version, fails here
	copies = []
	real_copy_command = rv.copy_command
	monkeypatch.setattr(rv, 'copy_command', lambda source, dest: copies.append(source) or real_copy_command(source, dest))
	short = os.path.join(job.monitor, 's')
	long_file = os.path.join(job.monitor, 'f' * size)
	os.rename(short, long_file)
	capsys.readouterr()
	versions = watched(job, ('move', long_file, short))
	assert len(versions) == 2 and version_names(job, 0) == ['a.txt', 's'] and copies == []
	if setup == 'limit':
		assert version_names(job, 1) == ['a.txt'] and name_lines(capsys, name_limited_vault) == lines_of(long_file)
	else:
		assert version_names(job, 1) == ['a.txt', 'f' * size] and read(os.path.join(versions[-1], 'f' * size)) == 's'
		assert name_lines(capsys, name_limited_vault) == {}
	assert probes(name_limited_vault) == ['f' * size]
	os.rename(long_file, short)
	versions = watched(job, ('move', short, long_file))
	assert len(versions) == 3 and version_names(job, 2) == ['a.txt', 's'] and read(os.path.join(versions[-1], 's')) == 's'
	# the 'limit' setup's version holds no long name to rename, so the file is copied in
	assert name_lines(capsys, name_limited_vault) == {} and copies == ([short] if setup == 'limit' else [])
	assert probes(name_limited_vault) == ['f' * size]


@pytest.mark.parametrize('setup', SETUPS)
def test_a_long_named_file_moved_under_a_short_name(job, name_limited_vault, capsys, setup):
	# FAILS ('limit'; 'probe': see SETUPS): 0.55.8 fails each attempt with "cannot look at <path> in the version: File name too long; ..."
	# from the batch that brings the long file, which 'limit' leaves out with its line and 'probe' backs up. Then moved into another folder
	# under a short name, it is in the version there, with no line. In 'limit' it is copied there, as no version holds it, and a door missed
	# at the move's source (the replay's rename or its delete of the source) looks at the long name in the version
	name_limited_vault.reported, size = SIZES[setup]
	seed_monitor(job, {'a.txt': 'a', 'd/b': 'b'})
	versions = run_backup(job)
	long_file = os.path.join(job.monitor, 'f' * size)
	write(long_file, 'long')
	capsys.readouterr()
	if setup == 'limit':
		assert watched(job, ('create', long_file)) == versions
		assert name_lines(capsys, name_limited_vault) == lines_of(long_file)
	else:
		versions = watched(job, ('create', long_file))
		assert len(versions) == 2 and version_names(job, 1) == ['a.txt', 'd', 'd/b', 'f' * size] and name_lines(capsys, name_limited_vault) == {}
	assert probes(name_limited_vault) == ['f' * size]
	target = os.path.join(job.monitor, 'd', 'g')
	os.rename(long_file, target)
	versions = watched(job, ('move', target, long_file))
	assert version_names(job, len(versions) - 1) == ['a.txt', 'd', 'd/b', 'd/g'] and read(os.path.join(versions[-1], 'd', 'g')) == 'long'
	assert len(versions) == (2 if setup == 'limit' else 3) and name_lines(capsys, name_limited_vault) == {}
	assert probes(name_limited_vault) == ['f' * size]


@pytest.mark.parametrize('setup', SETUPS)
def test_a_change_under_a_long_named_folder_on_two_renames(job, name_limited_vault, monkeypatch, capsys, setup):
	# FAILS ('limit'; 'probe': see SETUPS): 0.55.8 fails each attempt with "cannot look at <path> in the version: File name too long; ..."
	# from the batch that brings the folder, which 'limit' leaves out (untracked) and 'probe' backs up. rename_exchange raising EINVAL
	# (no_exchange), the vault takes two renames, and each phase is recorded first (pre_record()): in 'limit' a change of L/x beside a
	# sibling's has one line, and a predicate of the last name alone would let pre_record() meet L; in 'probe' it is backed up, with no
	# line, L/x and L pre-recorded as on 0.55.8
	def no_exchange(*args):
		raise OSError(errno.EINVAL, 'no exchange')
	monkeypatch.setattr(rv, 'rename_exchange', no_exchange)
	name_limited_vault.reported, size = SIZES[setup]
	seed_monitor(job, {'a.txt': 'a'})
	versions = run_backup(job)
	long_folder = os.path.join(job.monitor, 'L' * size)
	os.mkdir(long_folder)
	write(os.path.join(long_folder, 'x'), 'x')
	capsys.readouterr()
	if setup == 'limit':
		assert watched(job, ('create', long_folder + '/')) == versions
		assert name_lines(capsys, name_limited_vault) == lines_of(long_folder)
	else:
		versions = watched(job, ('create', long_folder + '/'))
		assert len(versions) == 2 and version_names(job, 1) == ['L' * size, 'L' * size + '/x', 'a.txt'] and name_lines(capsys, name_limited_vault) == {}
	assert probes(name_limited_vault) == ['L' * size]
	write(os.path.join(long_folder, 'x'), 'x2')
	write(os.path.join(job.monitor, 'a.txt'), 'a2')
	# what the phases record first ( TreeWriter.pre_record() ): in the 'probe' setup the long names too, as on 0.55.8, so a door of replay_ops()
	# or settle_ops() that left them out by the reported limit alone, which costs a flush a record and no change in the version, fails here
	pre_recorded = []
	real_pre_record = rv.TreeWriter.pre_record
	def spy(self, ops, *args, **kwargs):
		pre_recorded.extend(ops)
		return real_pre_record(self, ops, *args, **kwargs)
	monkeypatch.setattr(rv.TreeWriter, 'pre_record', spy)
	versions = watched(job, ('modify', os.path.join(job.monitor, 'a.txt')), ('modify', os.path.join(long_folder, 'x')))
	assert read(os.path.join(versions[-1], 'a.txt')) == 'a2'
	if setup == 'limit':
		assert len(versions) == 2 and version_names(job, 1) == ['a.txt'] and pre_recorded == [('entry', 'a.txt')]
		assert name_lines(capsys, name_limited_vault) == lines_of(os.path.join(long_folder, 'x'))
	else:
		assert len(versions) == 3 and read(os.path.join(versions[-1], 'L' * size, 'x')) == 'x2' and name_lines(capsys, name_limited_vault) == {}
		assert pre_recorded == [('entry', 'a.txt'), ('entry', 'L' * size + '/x'), ('folder', 'L' * size)]
	assert probes(name_limited_vault) == ['L' * size]


@pytest.mark.parametrize('setup', SETUPS)
def test_a_folder_renamed_to_a_long_name(job, name_limited_vault, capsys, setup):
	# FAILS ('limit'; 'probe': see SETUPS): 0.55.8 fails each attempt with "cannot look at <path> in the version: File name too long; ..." at
	# the rename's target. In 'limit' the folder with all under it is left out with one line, and history shows it deleted at its old place;
	# in 'probe' the version holds it, with all under it, at its new name, with no line
	name_limited_vault.reported, size = SIZES[setup]
	seed_monitor(job, {'a.txt': 'a', 'd/x': 'x', 'd/e/y': 'y'})
	run_backup(job)
	folder = os.path.join(job.monitor, 'd')
	long_folder = os.path.join(job.monitor, 'L' * size)
	os.rename(folder, long_folder)
	capsys.readouterr()
	versions = watched(job, ('move', long_folder + '/', folder + '/'))
	assert len(versions) == 2 and version_names(job, 0) == ['a.txt', 'd', 'd/e', 'd/e/y', 'd/x']
	if setup == 'limit':
		assert version_names(job, 1) == ['a.txt'] and name_lines(capsys, name_limited_vault) == lines_of(long_folder)
		assert history_of(job, folder + '/')[0] == (1, 'delete')
		assert history_of(job, os.path.join(folder, 'x'))[0] == (1, 'delete')
	else:
		long = 'L' * size
		assert version_names(job, 1) == [long, f'{long}/e', f'{long}/e/y', f'{long}/x', 'a.txt'] and read(os.path.join(versions[-1], long, 'e', 'y')) == 'y'
		assert name_lines(capsys, name_limited_vault) == {}
	assert probes(name_limited_vault) == ['L' * size]


@pytest.mark.parametrize('setup', SETUPS)
def test_a_chmod_of_a_long_named_folder_under_only_sync_attributes(job, name_limited_vault, capsys, setup):
	# FAILS ('limit'; 'probe': see SETUPS): 0.55.8 fails each attempt with "cannot look at <path> in the version: File name too long; ..."
	# from the batch that brings the folder. Its chmod, Only Sync Attributes on, beside a sibling's change: in 'limit' its line, in 'probe'
	# its mode in the version, with no line, and either way the batch's other changes committed
	name_limited_vault.reported, size = SIZES[setup]
	seed_monitor(job, {'a.txt': 'a'})
	versions = run_backup(job, only_sync_attributes=True)
	long_folder = os.path.join(job.monitor, 'L' * size)
	os.mkdir(long_folder)
	write(os.path.join(long_folder, 'x'), 'x')
	capsys.readouterr()
	if setup == 'limit':
		assert watched(job, ('create', long_folder + '/'), only_sync_attributes=True) == versions
		assert name_lines(capsys, name_limited_vault) == lines_of(long_folder)
	else:
		versions = watched(job, ('create', long_folder + '/'), only_sync_attributes=True)
		assert len(versions) == 2 and version_names(job, 1) == ['L' * size, 'L' * size + '/x', 'a.txt'] and name_lines(capsys, name_limited_vault) == {}
	assert probes(name_limited_vault) == ['L' * size]
	os.chmod(long_folder, a_mode_other_than(long_folder))
	write(os.path.join(job.monitor, 'a.txt'), 'a2')
	versions = watched(job, ('attrib', long_folder + '/'), ('modify', os.path.join(job.monitor, 'a.txt')), only_sync_attributes=True)
	assert read(os.path.join(versions[-1], 'a.txt')) == 'a2'
	if setup == 'limit':
		assert len(versions) == 2 and version_names(job, 1) == ['a.txt'] and name_lines(capsys, name_limited_vault) == lines_of(long_folder)
	else:
		assert len(versions) == 3 and os.lstat(os.path.join(versions[-1], 'L' * size)).st_mode == os.lstat(long_folder).st_mode
		assert name_lines(capsys, name_limited_vault) == {}
	assert probes(name_limited_vault) == ['L' * size]


@pytest.mark.parametrize('setup', SETUPS)
def test_the_name_rule_counts_bytes_not_characters(job, name_limited_vault, capsys, setup):
	# FAILS ('limit'; 'probe': see SETUPS): 0.55.8 fails each attempt with "cannot look at <path> in the version: File name too long; ..." at
	# '文' * 34. In 'limit', at its reported 100: a name of 100 bytes is kept; '文' * 34, 102 bytes in 34 characters, is probed and left out;
	# '文' * 33, 99 bytes, is kept. In 'probe', at its reported 50: a name of 50 bytes and '文' * 16 (48 bytes) are not probed, and '文' * 17
	# (51 bytes) is, and all three are backed up
	edge = name_limited_vault.reported = SIZES[setup][0]
	seed_monitor(job, {'a.txt': 'a'})
	run_backup(job)
	long, short = '文' * (edge // 3 + 1), '文' * (edge // 3)
	names = ['b' * edge, long, short]
	for name in names:
		write(os.path.join(job.monitor, name), name)
	capsys.readouterr()
	versions = watched(job, *(('create', os.path.join(job.monitor, name)) for name in names))
	assert len(versions) == 2 and read(os.path.join(versions[-1], short)) == short
	if setup == 'limit':
		assert version_names(job, 1) == sorted(['a.txt', 'b' * edge, short])
		assert name_lines(capsys, name_limited_vault) == lines_of(os.path.join(job.monitor, long))
	else:
		assert version_names(job, 1) == sorted(['a.txt', *names]) and read(os.path.join(versions[-1], long)) == long
		assert name_lines(capsys, name_limited_vault) == {}
	assert probes(name_limited_vault) == [long]


@pytest.mark.parametrize('setup', SETUPS)
def test_a_full_comparison_meeting_a_long_name(job, name_limited_vault, capsys, setup):
	# FAILS ('limit'; 'probe': see SETUPS): 0.55.8 fails each attempt with "cannot look at <path> in the version: File name too long; ...".
	# The comparison finds the name untracked: in 'limit' the check drops it with one line and no version is made, in 'probe' it is backed
	# up, with no line; either way the matched time moves to the comparison's own: the check's line writer put no plain path in reported
	name_limited_vault.reported, size = SIZES[setup]
	seed_monitor(job, {'a.txt': 'a'})
	versions = run_backup(job, matched_since=1)
	long_file = os.path.join(job.monitor, 'f' * size)
	# the root's times kept, so the file is the only difference the comparison finds
	times = os.stat(job.monitor)
	write(long_file, 'f')
	os.utime(job.monitor, ns=(times.st_atime_ns, times.st_mtime_ns))
	capsys.readouterr()
	mark = time.time_ns()
	if setup == 'limit':
		assert run_backup(job, matched_since=time.time_ns()) == versions
		assert name_lines(capsys, name_limited_vault) == lines_of(long_file)
	else:
		versions = run_backup(job, matched_since=time.time_ns())
		assert len(versions) == 2 and version_names(job, 1) == ['a.txt', 'f' * size] and name_lines(capsys, name_limited_vault) == {}
	found = matched(job)
	assert found[0] == os.path.basename(versions[-1]) and found[1] >= mark
	assert probes(name_limited_vault) == ['f' * size]


def test_a_vault_reporting_no_name_limit_backs_up_a_long_name(job, name_limited_vault, capsys):
	# pin: pathconf answering 0 and the refusal off (at 255, the real filesystem's): off a pool the name rule then asks only past 255 bytes, so
	# the 101-byte name is not probed and is backed up, as on 0.55.8
	name_limited_vault.reported = 0
	name_limited_vault.refuse_over = 255
	seed_monitor(job, {'a.txt': 'a'})
	run_backup(job)
	long_file = os.path.join(job.monitor, 'f' * 101)
	write(long_file, 'f')
	versions = watched(job, ('create', long_file))
	assert len(versions) == 2 and version_names(job, 1) == ['a.txt', 'f' * 101] and read(os.path.join(versions[-1], 'f' * 101)) == 'f'
	assert name_lines(capsys, name_limited_vault) == {}


def test_a_held_name_past_a_fallen_pool_limit_keeps_its_last_copy_until_it_is_deleted(job, fake_pool, name_limited_vault, capsys):
	# FAILS: 0.55.8 copies its change and deletes it; and, for the delete, cefbb25 left it out as well, with its line, so the newest version
	# kept the name the tree no longer had and a restore brought it back (the main session's call C-ah turned it round, 2026-12-09: Q56's
	# way out, "until it is renamed or removed in the monitored tree", cannot work else). A 60-byte name backed up at the fixture's 100, then
	# only the reported limit lowered to 50 (the refusal stays at 100), as a pool's limit falls when a disk of shorter names joins it: its
	# change, beside a sibling's change, logs its line, and the newest version holds its last copy, bytes as they were; its delete,
	# beside a sibling's change, is backed up with no line: the newest version no longer holds the name, no row of it
	fake_pool.add(job.vault, ['a', 'b'])
	seed_monitor(job, {'a.txt': 'a'})
	held = os.path.join(job.monitor, 'h' * 60)
	write(held, 'first')
	run_backup(job)
	assert version_names(job, 0) == ['a.txt', 'h' * 60]
	name_limited_vault.reported = 50
	sibling = os.path.join(job.monitor, 'a.txt')
	write(held, 'second')
	write(sibling, 'a2')
	capsys.readouterr()
	versions = watched(job, ('modify', held), ('modify', sibling))
	assert len(versions) == 2 and read(os.path.join(versions[-1], 'a.txt')) == 'a2' and read(os.path.join(versions[-1], 'h' * 60)) == 'first'
	assert name_lines(capsys, name_limited_vault) == lines_of(held, cause=LIMIT_50_LINE)
	os.remove(held)
	write(sibling, 'a3')
	capsys.readouterr()
	versions = watched(job, ('delete', held), ('modify', sibling))
	assert len(versions) == 3 and read(os.path.join(versions[-1], 'a.txt')) == 'a3' and version_names(job, 2) == ['a.txt']
	assert not tracked(job, 'h' * 60) and name_lines(capsys, name_limited_vault) == {}
	assert history_of(job, held)[0] == (2, 'delete')


def test_the_check_gives_a_delete_the_version_holds_nothing_of_no_line_and_a_held_one_its_change(job, name_limited_vault, capsys):
	# FAILS on cefbb25: entries_all_drop_out() logged the name rule's "kept" line for the delete of a name no row of the version tracks, a line the
	# replay's left_out() never gives ("the vault keeps what it holds of it", of a name it holds nothing of); and, for a name the version
	# holds, it asked a pool's limit: the delete of a 60-byte name under a limit lowered to 50 was left out (True), though the pool's disks
	# hold the name. The check alone on a pool's name rule (the limit given by hand): a delete of a 101-byte name the version never held, past
	# the limit of 100, drops out with no line (True); that of the tracked 60-byte name under 50 changes the version (False), no line
	seed_monitor(job, {'a.txt': 'a', 'h' * 60: 'h'})
	versions = run_backup(job)
	names = rv.VaultNames(job.job_vault, True)
	manifest = rv.VaultManifest(job.job_vault)
	def check(rel, limit):
		names.limit = names.threshold = limit
		return rv.entries_all_drop_out(OrderedDict([event_entry(job, rel, 'delete')]), job.monitor, versions[-1], job.job_vault, None, job.job_name, set(), manifest, True, vault_names=names)
	try:
		capsys.readouterr()
		assert check('x' * 101, 100) is True
		assert name_lines(capsys, name_limited_vault) == {}
		assert check('h' * 60, 50) is False
		assert name_lines(capsys, name_limited_vault) == {}
	finally:
		manifest.close()


def test_the_sweep_lists_a_held_long_named_folder_on_the_disk_that_holds_it(job, fake_pool, name_limited_vault, capsys):
	# pin: the sweep stays path-only, as on 0.55.8 (C-m), as a folder a version holds lists on the disk that holds it. The held 60-byte name of
	# the test above as a folder holding a file, under a touched scope (its parent folder renamed): no Cannot list line, its rows neither
	# missing nor removed
	fake_pool.add(job.vault, ['a', 'b'])
	held = 'h' * 60
	seed_monitor(job, {'a.txt': 'a', f'p/{held}/x': 'x'})
	run_backup(job)
	name_limited_vault.reported = 50
	os.rename(os.path.join(job.monitor, 'p'), os.path.join(job.monitor, 'q'))
	capsys.readouterr()
	versions = watched(job, ('move', os.path.join(job.monitor, 'q') + '/', os.path.join(job.monitor, 'p') + '/'))
	assert len(versions) == 2 and version_names(job, 1) == ['a.txt', 'q', f'q/{held}', f'q/{held}/x']
	assert tracked(job, f'q/{held}/') and tracked(job, f'q/{held}/x') and read(os.path.join(versions[-1], 'q', held, 'x')) == 'x'
	out = capsys.readouterr()
	assert 'Cannot list' not in out.out + out.err and 'Traceback' not in out.out + out.err


@pytest.mark.parametrize('setup', SETUPS)
def test_a_folder_created_holding_long_names(job, name_limited_vault, capsys, setup):
	# FAILS ('limit'; 'probe': see SETUPS): 0.55.8 fails each attempt with "cannot look at <path> in the version: File name too long; ...".
	# Review Focus 1: mkdir n; n/<long file>; n/<long folder>/y; n/ok in one batch: its copy walk meets the long names through left_out(),
	# not through an entry of their own. In 'limit' n/ and n/ok in the version, two lines, the long folder with all under it; in 'probe' all
	# of it, with no line
	name_limited_vault.reported, size = SIZES[setup]
	seed_monitor(job, {'a.txt': 'a'})
	run_backup(job)
	folder = os.path.join(job.monitor, 'n')
	os.mkdir(folder)
	long_file = os.path.join(folder, 'f' * size)
	write(long_file, 'f')
	long_folder = os.path.join(folder, 'L' * size)
	os.mkdir(long_folder)
	write(os.path.join(long_folder, 'y'), 'y')
	write(os.path.join(folder, 'ok'), 'ok')
	capsys.readouterr()
	versions = watched(job, ('create', folder + '/'), ('create', long_file), ('create', long_folder + '/'), ('create', os.path.join(long_folder, 'y')),
		('create', os.path.join(folder, 'ok')))
	assert len(versions) == 2 and read(os.path.join(versions[-1], 'n', 'ok')) == 'ok'
	if setup == 'limit':
		assert version_names(job, 1) == ['a.txt', 'n', 'n/ok'] and name_lines(capsys, name_limited_vault) == lines_of(long_file, long_folder)
	else:
		assert version_names(job, 1) == ['a.txt', 'n', f'n/{"L" * size}', f'n/{"L" * size}/y', f'n/{"f" * size}', 'n/ok']
		assert read(os.path.join(versions[-1], 'n', 'L' * size, 'y')) == 'y' and name_lines(capsys, name_limited_vault) == {}
	assert probes(name_limited_vault) == sorted(['f' * size, 'L' * size])


@pytest.mark.parametrize('setup', SETUPS)
def test_a_long_name_that_is_not_utf8_is_judged_by_its_bytes(job, name_limited_vault, capsys, setup):
	# FAILS ('limit'; 'probe': see SETUPS): 0.55.8 fails each attempt with "cannot look at <path> in the version: File name too long; ...".
	# Review Focus 2: in 'limit' a name of 101 Latin-1 bytes, os.fsdecode(b'\xe9' * 101), is probed by its bytes and left out with its line,
	# printed through shown(), and b'\xe9' * 100 is probed too and taken (from round 0.55.9's Q60 a name whose bytes are not UTF-8 is asked at
	# any length); in 'probe' b'\xe9' * 60 is probed by its bytes and backed up, and so is b'\xe9' * 50
	name_limited_vault.reported, size = SIZES[setup]
	seed_monitor(job, {'a.txt': 'a'})
	run_backup(job)
	left = os.path.join(job.monitor, os.fsdecode(b'\xe9' * size))
	kept = os.path.join(job.monitor, os.fsdecode(b'\xe9' * name_limited_vault.reported))
	write(left, 'left')
	write(kept, 'kept')
	capsys.readouterr()
	try:
		versions = watched(job, ('create', left), ('create', kept))
	except Exception as e:
		# its text holds the names' raw bytes, which a worker of pytest-xdist cannot send back (a crashed worker, an INTERNALERROR that ends
		# the run): as the daemon prints it, through shown()
		raise AssertionError(rv.shown(f'{type(e).__name__}: {e}')) from None
	assert len(versions) == 2 and read(os.path.join(versions[-1], os.path.basename(kept))) == 'kept'
	if setup == 'limit':
		assert version_names(job, 1) == sorted(['a.txt', os.path.basename(kept)]) and name_lines(capsys, name_limited_vault) == lines_of(left)
	else:
		assert version_names(job, 1) == sorted(['a.txt', os.path.basename(kept), os.path.basename(left)])
		assert read(os.path.join(versions[-1], os.path.basename(left))) == 'left' and name_lines(capsys, name_limited_vault) == {}
	# from round 0.55.9's Q60 a name whose bytes are not UTF-8 is asked at any length, so kept, within the threshold, is asked too, and taken
	assert probes(name_limited_vault) == sorted([os.path.basename(left), os.path.basename(kept)])


@pytest.mark.parametrize('setup', SETUPS)
def test_a_long_named_symlink(job, name_limited_vault, capsys, setup):
	# FAILS ('limit'; 'probe': see SETUPS): 0.55.8 fails each attempt with "cannot look at <path> in the version: File name too long; ..."
	# (the link pass's look in the version). The link door: in 'limit' a symlink of a 101-byte name alone makes no version, with its line,
	# and beside a sibling's change the sibling is backed up and the link left out, with its line, and no symlink is tried in the version;
	# in 'probe' the link is backed up, with no line, and kept beside the sibling's change
	name_limited_vault.reported, size = SIZES[setup]
	seed_monitor(job, {'a.txt': 'a'})
	versions = run_backup(job)
	link = os.path.join(job.monitor, 'l' * size)
	os.symlink('a.txt', link)
	capsys.readouterr()
	if setup == 'limit':
		assert watched(job, ('create', link)) == versions
		assert name_lines(capsys, name_limited_vault) == lines_of(link)
	else:
		versions = watched(job, ('create', link))
		assert len(versions) == 2 and version_names(job, 1) == ['a.txt', 'l' * size] and os.readlink(os.path.join(versions[-1], 'l' * size)) == 'a.txt'
		assert name_lines(capsys, name_limited_vault) == {}
	assert probes(name_limited_vault) == ['l' * size]
	sibling = os.path.join(job.monitor, 'a.txt')
	write(sibling, 'a2')
	versions = watched(job, ('modify', sibling), ('create', link))
	assert read(os.path.join(versions[-1], 'a.txt')) == 'a2'
	if setup == 'limit':
		assert len(versions) == 2 and version_names(job, 1) == ['a.txt'] and name_lines(capsys, name_limited_vault) == lines_of(link)
	else:
		assert len(versions) == 3 and version_names(job, 2) == ['a.txt', 'l' * size] and name_lines(capsys, name_limited_vault) == {}
	assert probes(name_limited_vault) == ['l' * size]


# ---- round 0.55.9, spec section 5 (Task 2): off a pool the vault is asked by a probe in staging about a name past 255 bytes or its reported
# limit [Q48] [Q55]


def test_a_vault_that_takes_more_than_it_reports_is_asked_by_a_probe(job, name_limited_vault, monkeypatch, capsys):
	# FAILS: [Q48] Task 1 leaves the 60-byte name out. reported 50, refusal 100: a 60-byte name probed (one create under
	# staging/.name-probe-* a batch) and backed up, no line; a 101-byte name left out, "the limit of 50"; the probe's create
	# answering EIO fails the attempt with the error, and a later attempt goes on once it is gone
	name_limited_vault.reported = 50
	seed_monitor(job, {'a.txt': 'a'})
	run_backup(job)
	assert probes(name_limited_vault) == []
	taken, left = os.path.join(job.monitor, 'm' * 60), os.path.join(job.monitor, 'f' * 101)
	write(taken, 'm')
	write(left, 'f')
	capsys.readouterr()
	versions = watched(job, ('create', taken), ('create', left))
	assert len(versions) == 2 and version_names(job, 1) == ['a.txt', 'm' * 60] and read(os.path.join(versions[-1], 'm' * 60)) == 'm'
	assert name_lines(capsys, name_limited_vault) == lines_of(left, cause=LIMIT_50_LINE)
	assert probes(name_limited_vault) == ['f' * 101, 'm' * 60]
	# the probe's create answering EIO, as a failing disk would (made in the probe folder's handle, dir_fd)
	real_open, failed = os.open, []
	def failing(path, flags, *args, dir_fd=None, **kwargs):
		at = os.path.join(os.readlink(f'/proc/self/fd/{dir_fd}') if dir_fd is not None else '', os.fsdecode(path))
		if flags & os.O_CREAT and in_probe_folder(name_limited_vault, os.path.abspath(at)):
			failed.append(path)
			raise OSError(errno.EIO, os.strerror(errno.EIO), path)
		return real_open(path, flags, *args, dir_fd=dir_fd, **kwargs)
	monkeypatch.setattr(os, 'open', failing)
	write(taken, 'm2')
	capsys.readouterr()
	with pytest.raises(rv.JobFailure) as failure:
		watched(job, ('modify', taken))
	assert failed and not failure.value.permanent and committed_versions(job) == versions
	assert str(failure.value) == f'cannot ask the filesystem of {job.job_vault} whether it takes a name of 60 bytes: {os.strerror(errno.EIO)}'
	assert probe_folders_left(name_limited_vault) == []
	# gone: the next attempt, which starts with a full comparison, goes on
	monkeypatch.setattr(os, 'open', real_open)
	capsys.readouterr()
	versions = run_backup(job)
	assert len(versions) == 3 and read(os.path.join(versions[-1], 'm' * 60)) == 'm2' and name_lines(capsys, name_limited_vault) == lines_of(left, cause=LIMIT_50_LINE)
	assert probes(name_limited_vault) == ['f' * 101, 'm' * 60]


@pytest.mark.parametrize('reported', [1530, 0])
def test_a_vault_that_reports_more_than_it_takes_is_asked_by_a_probe(job, name_limited_vault, monkeypatch, capsys, reported):
	# FAILS: [Q55] pathconf 1,530 (one case) or 0 (the other), refusal at 255: Task 1 lets a 300-byte name through to the vault, whose refusal
	# fails every attempt (its threshold is the reported limit, or none, so refused() answers None for it here). Here it is probed and left out
	# with the probe's line, which names no figure; a 254-byte name is not probed. The monitored tree here holds no name past 255 bytes, so the
	# batch's doors are then run at a threshold of 100 (NAME_BYTES_WITHIN_UNITS set so, the refusal at 100): a 101-byte name probed and left
	# out with the probe's line, a 100-byte one backed up, not probed
	name_limited_vault.reported = reported
	name_limited_vault.refuse_over = 255
	seed_monitor(job, {'a.txt': 'a'})
	run_backup(job)
	assert probes(name_limited_vault) == []
	names = rv.VaultNames(job.job_vault, False)
	assert names.refused('d/' + 'f' * 300) == PROBE_LINE and names.refused('k' * 254) is None and names.refused('k' * 255) is None
	assert probes(name_limited_vault) == ['f' * 300] and probe_folders_left(name_limited_vault) == []
	monkeypatch.setattr(rv, 'NAME_BYTES_WITHIN_UNITS', 100)
	name_limited_vault.refuse_over = 100
	left, kept = os.path.join(job.monitor, 'f' * 101), os.path.join(job.monitor, 'k' * 100)
	write(left, 'f')
	write(kept, 'k')
	capsys.readouterr()
	versions = watched(job, ('create', left), ('create', kept))
	assert len(versions) == 2 and version_names(job, 1) == ['a.txt', 'k' * 100] and read(os.path.join(versions[-1], 'k' * 100)) == 'k'
	assert name_lines(capsys, name_limited_vault) == lines_of(left, cause=PROBE_LINE)
	assert probes(name_limited_vault) == ['f' * 101]


@pytest.mark.parametrize('vault_bytes', [4000, 4060])
def test_the_probe_answers_by_the_name_alone_under_a_job_vault_path_near_the_limit(tmp_path, vault_bytes):
	# FAILS: Task 2's first probe (7abcefe) gives the kernel whole paths: under a job vault path of 4,000 bytes its create's path, 4,144
	# bytes, passes Linux's 4,095, and that ENAMETOOLONG reads as the vault's refusal of a 100-byte name the filesystem takes (True); under
	# 4,060 the probe folder's mkdir, 4,103 bytes, fails the attempt (JobFailure). Asked through handles (dir_fd), the probe answers by the
	# name alone, as the filesystem here (255 bytes a name) does: the 100-byte name taken, a 256-byte one refused, no probe folder left
	job_vault, room = str(tmp_path), vault_bytes - len(os.fsencode(str(tmp_path)))
	while room > 201:
		job_vault, room = os.path.join(job_vault, 'v' * 200), room - 201
	job_vault = os.path.join(job_vault, 'v' * (room - 1))
	os.makedirs(job_vault)
	assert len(os.fsencode(job_vault)) == vault_bytes
	names = rv.VaultNames(job_vault, False)
	assert names.probe(b'n' * 100) is None and names.probe(b'r' * 256) == errno.ENAMETOOLONG
	assert [name for name in os.listdir(rv.staging_path(job_vault)) if name.startswith(PROBE_PREFIX)] == []


def test_the_probe_makes_staging_only_when_it_is_not_there(tmp_path, monkeypatch):
	# FAILS on c587acc, whose probe made staging first on every call (os.makedirs(exist_ok=True): a stat of the parent, a mkdir that answers
	# EEXIST and a stat of staging, three calls more for each name asked): the probe opens staging first, so its documented cost (two folder
	# opens, a mkdir, a create, an unlink and an rmdir) is true, and makes it, once, only when that open finds nothing there
	job_vault = str(tmp_path / 'job')
	os.makedirs(job_vault)
	names, made, real_makedirs = rv.VaultNames(job_vault, False), [], os.makedirs
	def makedirs(path, *args, **kwargs):
		made.append(path)
		return real_makedirs(path, *args, **kwargs)
	monkeypatch.setattr(os, 'makedirs', makedirs)
	assert names.probe(b'n' * 100) is None and made == [rv.staging_path(job_vault)]
	assert names.probe(b'm' * 100) is None and names.probe(b'o' * 100) is None and made == [rv.staging_path(job_vault)]
	assert os.listdir(rv.staging_path(job_vault)) == []


# ---- round 0.55.9, Q60 (the user's answer, 2026-12-08, "Leave it out, warn (Recommended)"): off a pool a name whose bytes are not UTF-8 is
# asked of the vault by the same probe, whatever its length, and one the vault cannot store (EINVAL or EILSEQ, as NTFS answers) is left out
# with its line, the job going on


# a name of 8 bytes and one of 101 whose bytes are not UTF-8 (Latin-1's é), as os.fsdecode() gives them: the short one within every threshold,
# so asked for its bytes alone; the long one past name_limited_vault()'s 100, asked on the base too
SHORT_NOT_UTF8 = os.fsdecode(b'caf\xe9.txt')
LONG_NOT_UTF8 = os.fsdecode(b'\xe9' * 101)
FOLDER_NOT_UTF8 = os.fsdecode(b'd\xff')
# the vault's refusals of such a name the tests run: ntfs3's and ntfs-3g's (the test VM's run of 2026-12-08)
CANNOT_STORE = [errno.EINVAL, errno.EILSEQ]


def cannot_store_line(code) -> str:
	'''The cause in the NOT BACKED UP line of a name the vault's filesystem answered code for when asked: it cannot store it.'''
	return f"the vault's filesystem cannot store a name in its path ({os.strerror(code)})"


# round 0.56.1 (spec section 3, Q102 (a)): the cause in the NOT BACKED UP line of a name holding a backslash on a vault typed ntfs3, which reads
# a backslash in the vault's own links back as a slash (on a pool, ", on the pool's disk <disk>" after it), and that line's end; written from
# the spec, never read from rv, which the tests would then check against itself
BACKSLASH_LINE = "a name in its path holds a backslash, which the vault's filesystem (ntfs3) reads back as a slash in the vault's links"
BACKSLASH_END = ("the vault keeps what it holds of it, and this version adds nothing of it; renamed without a backslash, or on a vault whose "
	"filesystem keeps it, it is backed up at its next change or the next full comparison")
# round 0.56.1 (spec section 3, the link read-back, Q102 (a)): the cause in the NOT BACKED UP line of a symlink whose text the vault's filesystem
# gives back otherwise (ntfs3 reads a backslash in a link's text back as a slash), before its end "; left out of this version"; written from
# the spec, never read from rv
LINK_READ_BACK_LINE = "a symlink whose text the vault's filesystem reads back otherwise (a backslash as a slash)"


def shown_failure(call, *args, **kwargs):
	'''
	call(*args, **kwargs); an exception it raises is raised again as an AssertionError of its text as the daemon prints it (rv.shown()): a
	text holding a name's raw bytes cannot be sent back by a worker of pytest-xdist (a crashed worker, an INTERNALERROR that ends the run).
	'''
	try:
		return call(*args, **kwargs)
	except Exception as e:
		raise AssertionError(rv.shown(f'{type(e).__name__}: {e}')) from None


@pytest.mark.parametrize('code', CANNOT_STORE, ids=['EINVAL', 'EILSEQ'])
def test_a_name_the_vault_cannot_store_is_left_out_and_the_version_committed(job, name_limited_vault, capsys, code):
	# FAILS on 2cbfe8e (the base of Q60's build), which asks nothing of a short name that is not UTF-8, so the first version's walk takes it in
	# and fails with a traceback ending
	# OSError: [Errno 22] Invalid argument (EINVAL) or OSError: [Errno 84] Invalid or incomplete multibyte or wide character (EILSEQ), kind_at()
	# of its copy's place; and a 101-byte one is asked, and its probe's refusal fails each attempt ("cannot ask the filesystem of <job vault>
	# whether it takes a name of 101 bytes: Invalid argument", or Invalid or incomplete multibyte or wide character). On a vault that answers
	# code for a name that is not UTF-8, as ntfs3 (EINVAL) and ntfs-3g (EILSEQ) do: the first
	# version leaves the short one out, with its line; a batch creating the long one, changing the short one and a sibling commits the sibling,
	# the two left out, one line each; each name asked once a batch; and a batch of the long one alone makes no version, with its line
	name_limited_vault.not_utf8 = code
	seed_monitor(job, {'a.txt': 'a', SHORT_NOT_UTF8: 's'})
	short, long, sibling = (os.path.join(job.monitor, name) for name in (SHORT_NOT_UTF8, LONG_NOT_UTF8, 'a.txt'))
	capsys.readouterr()
	versions = shown_failure(run_backup, job)
	assert version_names(job, 0) == ['a.txt'] and name_lines(capsys, name_limited_vault) == lines_of(short, cause=cannot_store_line(code))
	assert probes(name_limited_vault) == [SHORT_NOT_UTF8]
	write(long, 'l')
	write(short, 's2')
	write(sibling, 'a2')
	versions = shown_failure(watched, job, ('create', long), ('modify', short), ('modify', sibling))
	assert len(versions) == 2 and version_names(job, 1) == ['a.txt'] and read(os.path.join(versions[-1], 'a.txt')) == 'a2'
	assert name_lines(capsys, name_limited_vault) == lines_of(short, long, cause=cannot_store_line(code))
	assert probes(name_limited_vault) == sorted([SHORT_NOT_UTF8, LONG_NOT_UTF8])
	write(long, 'l2')
	assert shown_failure(watched, job, ('modify', long)) == versions
	assert name_lines(capsys, name_limited_vault) == lines_of(long, cause=cannot_store_line(code)) and probes(name_limited_vault) == [LONG_NOT_UTF8]


@pytest.mark.parametrize('code', CANNOT_STORE, ids=['EINVAL', 'EILSEQ'])
def test_a_folder_whose_name_the_vault_cannot_store_is_left_out_with_all_under_it(job, name_limited_vault, capsys, code):
	# FAILS on 2cbfe8e (the base of Q60's build), which asks nothing of a short name that is not UTF-8, so the replay meets the folder's name in
	# the version and each attempt
	# fails ("cannot look at <its path in the version> in the version: [Errno 22] Invalid argument; the next attempt goes on with it", 84 for
	# EILSEQ). A folder of such a name holding a file and a subfolder with a file, created in one batch beside a file ok: the version holds ok,
	# the folder is left out with all under it, one line; the folder asked once. A change of the file in it alone: no version, the file's line.
	# A file created in it beside a sibling's change, a batch that looks for the folder's place in the version (it names the folder whose
	# times the create moved, and the place it touched), where the vault answers code too: the sibling committed, the new file's line
	name_limited_vault.not_utf8 = code
	seed_monitor(job, {'a.txt': 'a'})
	run_backup(job)
	folder, ok = os.path.join(job.monitor, FOLDER_NOT_UTF8), os.path.join(job.monitor, 'ok')
	os.makedirs(os.path.join(folder, 'sub'))
	write(os.path.join(folder, 'x'), 'x')
	write(os.path.join(folder, 'sub', 'y'), 'y')
	write(ok, 'ok')
	capsys.readouterr()
	versions = shown_failure(watched, job, ('create', folder + '/'), ('create', os.path.join(folder, 'x')), ('create', os.path.join(folder, 'sub') + '/'),
		('create', os.path.join(folder, 'sub', 'y')), ('create', ok))
	assert len(versions) == 2 and version_names(job, 1) == ['a.txt', 'ok'] and read(os.path.join(versions[-1], 'ok')) == 'ok'
	assert name_lines(capsys, name_limited_vault) == lines_of(folder, cause=cannot_store_line(code)) and probes(name_limited_vault) == [FOLDER_NOT_UTF8]
	write(os.path.join(folder, 'x'), 'x2')
	assert shown_failure(watched, job, ('modify', os.path.join(folder, 'x'))) == versions
	assert name_lines(capsys, name_limited_vault) == lines_of(os.path.join(folder, 'x'), cause=cannot_store_line(code))
	assert probes(name_limited_vault) == [FOLDER_NOT_UTF8]
	new, sibling = os.path.join(folder, 'new'), os.path.join(job.monitor, 'a.txt')
	write(new, 'n')
	write(sibling, 'a2')
	versions = shown_failure(watched, job, ('create', new), ('modify', sibling))
	assert len(versions) == 3 and version_names(job, 2) == ['a.txt', 'ok'] and read(os.path.join(versions[-1], 'a.txt')) == 'a2'
	assert name_lines(capsys, name_limited_vault) == lines_of(new, cause=cannot_store_line(code)) and probes(name_limited_vault) == [FOLDER_NOT_UTF8]


def test_a_file_renamed_to_a_name_the_vault_cannot_store_and_back(job, name_limited_vault, capsys):
	# FAILS on 2cbfe8e (the base of Q60's build), which asks nothing of a short name that is not UTF-8, so the move's rename in the version fails
	# each attempt ("cannot look at
	# <its target in the version> in the version: [Errno 22] Invalid argument; ..."). On a vault answering EINVAL for one: s renamed to such a
	# name leaves the new version without it, the version before keeping it, with the target's line; renamed back, s is copied in, with no line
	name_limited_vault.not_utf8 = errno.EINVAL
	seed_monitor(job, {'a.txt': 'a', 's': 's'})
	run_backup(job)
	at = lambda name: os.path.join(job.monitor, name)
	os.rename(at('s'), at(SHORT_NOT_UTF8))
	capsys.readouterr()
	versions = shown_failure(watched, job, ('move', at(SHORT_NOT_UTF8), at('s')))
	assert len(versions) == 2 and version_names(job, 1) == ['a.txt'] and version_names(job, 0) == ['a.txt', 's']
	assert name_lines(capsys, name_limited_vault) == lines_of(at(SHORT_NOT_UTF8), cause=cannot_store_line(errno.EINVAL))
	os.rename(at(SHORT_NOT_UTF8), at('s'))
	versions = shown_failure(watched, job, ('move', at('s'), at(SHORT_NOT_UTF8)))
	assert len(versions) == 3 and read(os.path.join(versions[-1], 's')) == 's' and name_lines(capsys, name_limited_vault) == {}
	assert probes(name_limited_vault) == [SHORT_NOT_UTF8, SHORT_NOT_UTF8]


def test_a_name_that_is_not_utf8_on_a_vault_that_takes_it_is_backed_up_after_one_probe_a_batch(job, name_limited_vault, capsys):
	# FAILS on 2cbfe8e (the base of Q60's build), which asks the vault nothing of the short name (probes() lists the long one alone, each batch);
	# both are backed up there as
	# here. On a vault of a model that takes any bytes, names of up to 255 bytes, and reports 100 (the stand-in's: ext4 reports 255, the test VM's
	# run of 2026-12-08): the first version holds the short and the long name, each asked once; a batch changing both backs both up, each
	# asked once again; no line
	name_limited_vault.refuse_over = 255
	seed_monitor(job, {'a.txt': 'a', SHORT_NOT_UTF8: 's', LONG_NOT_UTF8: 'l'})
	capsys.readouterr()
	versions = shown_failure(run_backup, job)
	assert version_names(job, 0) == sorted(['a.txt', SHORT_NOT_UTF8, LONG_NOT_UTF8]) and name_lines(capsys, name_limited_vault) == {}
	assert probes(name_limited_vault) == sorted([SHORT_NOT_UTF8, LONG_NOT_UTF8])
	short, long = os.path.join(job.monitor, SHORT_NOT_UTF8), os.path.join(job.monitor, LONG_NOT_UTF8)
	write(short, 's2')
	write(long, 'l2')
	versions = shown_failure(watched, job, ('modify', short), ('modify', long))
	assert len(versions) == 2 and read(os.path.join(versions[-1], SHORT_NOT_UTF8)) == 's2' and read(os.path.join(versions[-1], LONG_NOT_UTF8)) == 'l2'
	assert name_lines(capsys, name_limited_vault) == {} and probes(name_limited_vault) == sorted([SHORT_NOT_UTF8, LONG_NOT_UTF8])


def test_a_valid_utf8_name_within_the_threshold_is_never_asked(job, name_limited_vault, capsys):
	# pin: as on the base, a name of valid UTF-8 within the threshold costs no probe, whatever its characters (ASCII, accented Latin, CJK, a
	# four-byte emoji), on a vault refusing names that are not UTF-8 (EINVAL) and taking 255 bytes; a 101-byte ASCII name beside them, past the
	# threshold, is asked once a batch, so the count is reached; all backed up, in the first version and a batch changing each
	name_limited_vault.not_utf8 = errno.EINVAL
	name_limited_vault.refuse_over = 255
	valid = ['plain.txt', 'café', '文字.txt', '\U0001f600', 'é' * 50]
	seed_monitor(job, {**{name: name for name in valid}, 'f' * 101: 'f'})
	capsys.readouterr()
	run_backup(job)
	assert version_names(job, 0) == sorted(valid + ['f' * 101]) and name_lines(capsys, name_limited_vault) == {}
	assert probes(name_limited_vault) == ['f' * 101]
	for name in valid + ['f' * 101]:
		write(os.path.join(job.monitor, name), name + '2')
	versions = watched(job, *(('modify', os.path.join(job.monitor, name)) for name in valid + ['f' * 101]))
	assert len(versions) == 2 and all(read(os.path.join(versions[-1], name)) == name + '2' for name in valid)
	assert name_lines(capsys, name_limited_vault) == {} and probes(name_limited_vault) == ['f' * 101]


def test_the_probe_of_a_name_that_is_not_utf8_answering_eio_fails_the_attempt(job, name_limited_vault, monkeypatch, capsys):
	# FAILS on 2cbfe8e (the base of Q60's build), which asks no probe of a short name that is not UTF-8, so the batch commits it (DID NOT RAISE).
	# Here its probe's create
	# answering EIO, as a failing disk would, fails the attempt with the probe's error, not as permanent, nothing committed and no probe folder
	# left; once that is gone, the next attempt, a full comparison, backs the name up on this vault, which takes it
	seed_monitor(job, {'a.txt': 'a'})
	versions = run_backup(job)
	short = os.path.join(job.monitor, SHORT_NOT_UTF8)
	write(short, 's')
	real_open, failed = os.open, []
	def failing(path, flags, *args, dir_fd=None, **kwargs):
		at = os.path.join(os.readlink(f'/proc/self/fd/{dir_fd}') if dir_fd is not None else '', os.fsdecode(path))
		if flags & os.O_CREAT and in_probe_folder(name_limited_vault, os.path.abspath(at)):
			failed.append(path)
			raise OSError(errno.EIO, os.strerror(errno.EIO), path)
		return real_open(path, flags, *args, dir_fd=dir_fd, **kwargs)
	monkeypatch.setattr(os, 'open', failing)
	capsys.readouterr()
	with pytest.raises(rv.JobFailure) as failure:
		watched(job, ('create', short))
	assert failed and not failure.value.permanent and committed_versions(job) == versions
	assert str(failure.value) == f'cannot ask the filesystem of {job.job_vault} whether it takes a name of 8 bytes: {os.strerror(errno.EIO)}'
	assert probe_folders_left(name_limited_vault) == []
	monkeypatch.setattr(os, 'open', real_open)
	capsys.readouterr()
	versions = shown_failure(run_backup, job)
	assert len(versions) == 2 and read(os.path.join(versions[-1], SHORT_NOT_UTF8)) == 's' and name_lines(capsys, name_limited_vault) == {}


def test_a_symlink_named_with_a_name_the_vault_cannot_store_is_left_out(job, name_limited_vault, capsys):
	# pin (Q60's build; a gap its tests left): passes on c587acc, fails on 2cbfe8e, whose check asks nothing of a short name that is not UTF-8, so
	# the link pass of the check before the hand-over (a link alone in a batch) looks for the link's place in the version and fails the attempt:
	# "cannot look at <its place in the version> in the version: [Errno 22] Invalid argument; ...". The link door, as
	# test_a_link_whose_vault_path_is_4096_bytes_is_left_out_and_the_batch_commits() has it for the length rule: on a vault answering EINVAL for
	# such a name, a symlink so named alone in a batch makes no version, with its line, and beside a sibling's change the sibling is backed up
	# and the link left out, with its line, and no symlink is tried in the version
	name_limited_vault.not_utf8 = errno.EINVAL
	seed_monitor(job, {'a.txt': 'a'})
	versions = run_backup(job)
	link = os.path.join(job.monitor, SHORT_NOT_UTF8)
	os.symlink('a.txt', link)
	capsys.readouterr()
	assert shown_failure(watched, job, ('create', link)) == versions
	assert name_lines(capsys, name_limited_vault) == lines_of(link, cause=cannot_store_line(errno.EINVAL))
	assert probes(name_limited_vault) == [SHORT_NOT_UTF8]
	sibling = os.path.join(job.monitor, 'a.txt')
	write(sibling, 'a2')
	versions = shown_failure(watched, job, ('modify', sibling), ('create', link))
	assert len(versions) == 2 and version_names(job, 1) == ['a.txt'] and read(os.path.join(versions[-1], 'a.txt')) == 'a2'
	assert name_lines(capsys, name_limited_vault) == lines_of(link, cause=cannot_store_line(errno.EINVAL)) and probes(name_limited_vault) == [SHORT_NOT_UTF8]


# ---- round 0.55.9, Q60 on a mergerfs pool: a name whose bytes are not UTF-8 is left out with its line where a disk of the pool is of a
# filesystem type that cannot store it (NAMES_AS_UTF16: ntfs3, and fuseblk, ntfs-3g's), read from the batch's mount table, whatever its
# length, the job going on; with no such disk it is judged by the pool's limit, as any name. Nothing is written on any disk to ask. A fake
# pool (FakePool): each disk a folder with a typed line in the fake mount table, every call at or under one recorded (name_limited_vault().disks)


def pool_of_types(job, fake_pool, vault, *types):
	'''
	A fake pool at the job's vault of one disk for each of types (filesystem types as the mount table names them), named a, b, ... in this
	order, which is the pool's, each a disk of vault (name_limited_vault()), so every call at or under it is recorded; the disks' paths. The
	vault's own folder, where the writes land, takes any bytes.
	'''
	disks = fake_pool.add(job.vault, list('abcdef'[:len(types)]), list(types))
	vault.disks.extend(disks)
	return disks


def disk_writes(vault, disks) -> list:
	'''
	[Q60] What the daemon wrote on the disks of a fake pool (pool_of_types()): each call name_limited_vault() saw at or under one that is no
	look, as (call, path), and each entry the disks hold (a disk is an empty folder until something writes there), as ('holds', path).
	'''
	calls = [(call, path) for call, path in vault.on_disks if call not in LOOKS]
	held = [('holds', os.path.join(root, name)) for disk in disks for root, folders, files in os.walk(disk) for name in folders + files]
	return calls + held


class Reads(list):
	'''rule_reads()'s list, which takes its raising and counts every read of the table in all.'''
	raising = None
	all = 0


@pytest.fixture
def rule_reads(monkeypatch):
	'''
	[Q60] The reads of the mount table the name rule makes of its own, each the name of the VaultNames method it came from, in the list this
	gives: none, as the rule goes by the batch's table. The stack is walked from the read's caller up, so one through current_mount_table() counts.
	all counts every read, the batch's own among them. With its raising set to an OSError, each read raises it instead.
	'''
	reads = Reads()
	real = rv.read_mount_table
	methods = {function.__code__ for function in vars(rv.VaultNames).values() if hasattr(function, '__code__')}
	def read_mount_table():
		reads.all += 1
		frame = sys._getframe(1)
		while frame is not None:
			if frame.f_code in methods:
				reads.append(frame.f_code.co_name)
			frame = frame.f_back
		if reads.raising is not None:
			raise reads.raising
		return real()
	monkeypatch.setattr(rv, 'read_mount_table', read_mount_table)
	return reads


def unstored_on_disk_line(fstype, disk) -> str:
	'''The cause in the NOT BACKED UP line of a name whose bytes are not UTF-8, on a pool whose disk at disk is of fstype, one of NAMES_AS_UTF16.'''
	return f"the vault's filesystem cannot store a name in its path (its bytes are not UTF-8, which {fstype} on the pool's disk {disk} does not store)"


@pytest.mark.parametrize('types', [('xfs', 'ntfs3'), ('fuseblk', 'xfs')], ids=['the second disk ntfs3', 'the first disk fuseblk'])
def test_on_a_pool_with_a_disk_that_cannot_store_it_a_name_that_is_not_utf8_is_left_out_and_the_job_goes_on(job, fake_pool, name_limited_vault,
		rule_reads, capsys, types):
	# FAILS on 861e975 (this change's base): it asks each disk by a probe in its place of the job vault's staging, which it makes there, and the
	# fake disks take any bytes, so V0 holds the name, with no line (on a real pool with an NTFS disk, a write of it the create policy puts there
	# fails every attempt). A pool of two disks, one of a type that cannot store a name whose bytes are not UTF-8 (ntfs3 second, or fuseblk, ntfs-3g's,
	# first): the short name is left out of the first version with its line, naming that disk and its type; a batch creating a long one (past
	# the pool's limit of 100), changing the short one and a sibling backs the sibling up and leaves both out, one line each, the long one with
	# the cannot-store line, not the limit's; a batch of the long one alone makes no version, with its line. In each batch the rule reads no
	# mount table of its own, nothing is probed, and nothing is written on either disk
	disks = pool_of_types(job, fake_pool, name_limited_vault, *types)
	disk, fstype = next((disk, fstype) for disk, fstype in zip(disks, types) if fstype != 'xfs')
	cause = unstored_on_disk_line(fstype, disk)
	seed_monitor(job, {'a.txt': 'a', SHORT_NOT_UTF8: 's'})
	short, long, sibling = (os.path.join(job.monitor, name) for name in (SHORT_NOT_UTF8, LONG_NOT_UTF8, 'a.txt'))
	capsys.readouterr()
	versions = shown_failure(run_backup, job)
	assert version_names(job, 0) == ['a.txt'] and name_lines(capsys, name_limited_vault) == lines_of(short, cause=cause)
	assert probes(name_limited_vault) == [] and disk_writes(name_limited_vault, disks) == [] and rule_reads == []
	write(long, 'l')
	write(short, 's2')
	write(sibling, 'a2')
	versions = shown_failure(watched, job, ('create', long), ('modify', short), ('modify', sibling))
	assert len(versions) == 2 and version_names(job, 1) == ['a.txt'] and read(os.path.join(versions[-1], 'a.txt')) == 'a2'
	assert name_lines(capsys, name_limited_vault) == lines_of(short, long, cause=cause)
	assert probes(name_limited_vault) == [] and disk_writes(name_limited_vault, disks) == [] and rule_reads == []
	write(long, 'l2')
	assert shown_failure(watched, job, ('modify', long)) == versions
	assert name_lines(capsys, name_limited_vault) == lines_of(long, cause=cause)
	assert probes(name_limited_vault) == [] and disk_writes(name_limited_vault, disks) == [] and rule_reads == []


def test_on_a_pool_with_an_ntfs_disk_a_folder_that_is_not_utf8_is_left_out_with_all_under_it(job, fake_pool, name_limited_vault, rule_reads,
		capsys):
	# FAILS on 861e975: it asks each disk by a probe, which the fake disks take, so the version holds the folder and all under it, with no line. On a
	# pool of an xfs disk and an ntfs3 one: a folder of such a name holding a file and a subfolder with a file, created in one batch beside a
	# file ok, is left out with all under it, one line, the version holding ok; a file created in it beside a sibling's change is left out,
	# with its line, the sibling committed. No read of the mount table for the rule, nothing probed or written on a disk
	disks = pool_of_types(job, fake_pool, name_limited_vault, 'xfs', 'ntfs3')
	cause = unstored_on_disk_line('ntfs3', disks[1])
	seed_monitor(job, {'a.txt': 'a'})
	run_backup(job)
	folder, ok = os.path.join(job.monitor, FOLDER_NOT_UTF8), os.path.join(job.monitor, 'ok')
	os.makedirs(os.path.join(folder, 'sub'))
	write(os.path.join(folder, 'x'), 'x')
	write(os.path.join(folder, 'sub', 'y'), 'y')
	write(ok, 'ok')
	capsys.readouterr()
	versions = shown_failure(watched, job, ('create', folder + '/'), ('create', os.path.join(folder, 'x')), ('create', os.path.join(folder, 'sub') + '/'),
		('create', os.path.join(folder, 'sub', 'y')), ('create', ok))
	assert len(versions) == 2 and version_names(job, 1) == ['a.txt', 'ok'] and read(os.path.join(versions[-1], 'ok')) == 'ok'
	assert name_lines(capsys, name_limited_vault) == lines_of(folder, cause=cause)
	assert probes(name_limited_vault) == [] and disk_writes(name_limited_vault, disks) == [] and rule_reads == []
	new, sibling = os.path.join(folder, 'new'), os.path.join(job.monitor, 'a.txt')
	write(new, 'n')
	write(sibling, 'a2')
	versions = shown_failure(watched, job, ('create', new), ('modify', sibling))
	assert len(versions) == 3 and version_names(job, 2) == ['a.txt', 'ok'] and read(os.path.join(versions[-1], 'a.txt')) == 'a2'
	assert name_lines(capsys, name_limited_vault) == lines_of(new, cause=cause)
	assert probes(name_limited_vault) == [] and disk_writes(name_limited_vault, disks) == [] and rule_reads == []


def test_on_a_pool_with_an_ntfs_disk_a_file_renamed_to_a_name_that_is_not_utf8_and_back(job, fake_pool, name_limited_vault, rule_reads, capsys):
	# FAILS on 861e975: it asks each disk by a probe, which the fake disks take, so the rename is made in the version, with no line. On a pool of an
	# ntfs3 disk and an xfs one: s renamed to such a name leaves the new version without it, the version before keeping it, with the target's
	# line; renamed back, s is copied in, with no line. Nothing probed or written on a disk
	disks = pool_of_types(job, fake_pool, name_limited_vault, 'ntfs3', 'xfs')
	seed_monitor(job, {'a.txt': 'a', 's': 's'})
	run_backup(job)
	at = lambda name: os.path.join(job.monitor, name)
	os.rename(at('s'), at(SHORT_NOT_UTF8))
	capsys.readouterr()
	versions = shown_failure(watched, job, ('move', at(SHORT_NOT_UTF8), at('s')))
	assert len(versions) == 2 and version_names(job, 1) == ['a.txt'] and version_names(job, 0) == ['a.txt', 's']
	assert name_lines(capsys, name_limited_vault) == lines_of(at(SHORT_NOT_UTF8), cause=unstored_on_disk_line('ntfs3', disks[0]))
	assert rule_reads == []
	os.rename(at(SHORT_NOT_UTF8), at('s'))
	versions = shown_failure(watched, job, ('move', at('s'), at(SHORT_NOT_UTF8)))
	out = capsys.readouterr()
	assert len(versions) == 3 and read(os.path.join(versions[-1], 's')) == 's' and name_lines(SimpleNamespace(readouterr=lambda: out), name_limited_vault) == {}
	# the move's source, a name the version never held, is judged by the rule as before: left out, so the replay tries no rename from it (one
	# from a name the version lacks logs that it is not renaming)
	assert 'Not renaming' not in out.out + out.err and rule_reads == []
	assert probes(name_limited_vault) == [] and disk_writes(name_limited_vault, disks) == []


def retyped(fake_pool, vault, disk, fstype):
	'''
	The disk of a fake pool is of filesystem type fstype from now on: a disk mounted again, its line in the fake mount table new (its folder
	stays). What the fake's own make of the folder did there is no call of the daemon's: vault's record of the disks' calls is cleared.
	'''
	fake_pool.drop(disk)
	fake_pool.add_mount(disk, fstype)
	vault.on_disks.clear()


def test_on_a_pool_a_delete_or_a_move_of_a_name_the_version_holds_is_not_held_back_by_the_encoding_rule(job, fake_pool, name_limited_vault, rule_reads,
		capsys):
	# FAILS on 7f0fcca: the rule leaves a delete out as it does a create, with its line, so the version keeps the name (the batch of the delete
	# alone makes no version; on a real pool the held name's forward link may then fail the hand-over, reasoned, not run, and only where the
	# create policy puts it on the NTFS disk), and a move from it has its source's delete left out with its line, its ASCII target not refused.
	# Two names whose bytes are not UTF-8 backed up while both disks were xfs (V0, the second as `moved`); then
	# the second disk is ntfs3: a name the tree no longer holds is a delete the version takes, as for any name: (1) the first deleted, V1 lacks it,
	# history shows the delete, no line, and no read of the mount table (the replayed delete asks the rule nothing and no disk's type; its record
	# renames the entry on the disk that holds it); (2) the second renamed to an
	# ASCII name (a move whose source the version holds): V2 holds the new name and not the old, no line, no read; (3) the rule stands for what
	# writes a name: a new file of the first name is left out with its line, no version; and a move from a name the version never held
	# (that new file) to an ASCII name is judged as before, its source left out and its target copied
	disks = pool_of_types(job, fake_pool, name_limited_vault, 'xfs', 'xfs')
	moved = os.fsdecode(b'ol\xe9')
	seed_monitor(job, {'a.txt': 'a', SHORT_NOT_UTF8: 's', moved: 'o'})
	at = lambda name: os.path.join(job.monitor, name)
	run_backup(job)
	assert version_names(job, 0) == sorted(['a.txt', SHORT_NOT_UTF8, moved])
	retyped(fake_pool, name_limited_vault, disks[1], 'ntfs3')
	cause = unstored_on_disk_line('ntfs3', disks[1])
	capsys.readouterr()
	os.remove(at(SHORT_NOT_UTF8))
	versions = shown_failure(watched, job, ('delete', at(SHORT_NOT_UTF8)))
	assert len(versions) == 2 and version_names(job, 1) == sorted(['a.txt', moved])
	assert history_of(job, at(SHORT_NOT_UTF8))[0] == (1, 'delete')
	assert name_lines(capsys, name_limited_vault) == {} and rule_reads == []
	assert probes(name_limited_vault) == [] and disk_writes(name_limited_vault, disks) == []
	os.rename(at(moved), at('plain'))
	versions = shown_failure(watched, job, ('move', at('plain'), at(moved)))
	assert len(versions) == 3 and version_names(job, 2) == ['a.txt', 'plain'] and read(os.path.join(versions[-1], 'plain')) == 'o'
	assert name_lines(capsys, name_limited_vault) == {} and rule_reads == []
	assert probes(name_limited_vault) == [] and disk_writes(name_limited_vault, disks) == []
	write(at(SHORT_NOT_UTF8), 's2')
	assert shown_failure(watched, job, ('create', at(SHORT_NOT_UTF8))) == versions
	assert name_lines(capsys, name_limited_vault) == lines_of(at(SHORT_NOT_UTF8), cause=cause) and rule_reads == []
	os.rename(at(SHORT_NOT_UTF8), at('other'))
	versions = shown_failure(watched, job, ('move', at('other'), at(SHORT_NOT_UTF8)))
	assert len(versions) == 4 and version_names(job, 3) == ['a.txt', 'other', 'plain'] and read(os.path.join(versions[-1], 'other')) == 's2'
	# the source is left out, so no rename from it is tried, which would log that it is not renaming
	out = capsys.readouterr()
	assert 'Not renaming' not in out.out + out.err
	assert name_lines(SimpleNamespace(readouterr=lambda: out), name_limited_vault) == {} and rule_reads == []
	assert probes(name_limited_vault) == [] and disk_writes(name_limited_vault, disks) == []


def test_on_a_pool_a_folder_the_version_holds_that_is_not_utf8_is_deleted_with_all_under_it(job, fake_pool, name_limited_vault, rule_reads, capsys):
	# FAILS on 7f0fcca: the delete of a folder whose name is not UTF-8 is left out, so the batch makes no version and the version before keeps the folder with all under it.
	# A folder of such a name holding a file and a subfolder with a file, backed up while both disks were xfs, the second ntfs3 then: the folder
	# deleted in the tree is gone, with all under it, from the next version, no line, no read of the mount table
	disks = pool_of_types(job, fake_pool, name_limited_vault, 'xfs', 'xfs')
	folder = os.path.join(job.monitor, FOLDER_NOT_UTF8)
	seed_monitor(job, {'a.txt': 'a', f'{FOLDER_NOT_UTF8}/x': 'x', f'{FOLDER_NOT_UTF8}/sub/y': 'y'})
	run_backup(job)
	assert version_names(job, 0) == sorted(['a.txt', FOLDER_NOT_UTF8, f'{FOLDER_NOT_UTF8}/x', f'{FOLDER_NOT_UTF8}/sub', f'{FOLDER_NOT_UTF8}/sub/y'])
	retyped(fake_pool, name_limited_vault, disks[1], 'ntfs3')
	capsys.readouterr()
	shutil.rmtree(folder)
	versions = shown_failure(watched, job, ('delete', folder + '/'))
	assert len(versions) == 2 and version_names(job, 1) == ['a.txt']
	assert history_of(job, folder + '/')[0] == (1, 'delete')
	assert name_lines(capsys, name_limited_vault) == {} and rule_reads == []
	assert probes(name_limited_vault) == [] and disk_writes(name_limited_vault, disks) == []


def test_on_a_pool_a_held_long_name_that_is_not_utf8_is_deleted_past_a_fallen_limit(job, fake_pool, name_limited_vault, rule_reads, capsys):
	# FAILS on cefbb25: the delete is left out by the limit, with the limit's line, so the version keeps a name the tree no longer has (the
	# main session's call C-ah, 2026-12-09: the delete of a name the version holds is judged by the path rule alone on a pool, as the
	# encoding rule's exemption was, 9f2a452; the test of this name before it pinned the limit's rule, as Q56's answer for a name held past a
	# fallen pool limit then stood). A name of 60 bytes that is not UTF-8, backed up at the fixture's limit of 100 while both disks were xfs,
	# then the pool's reported limit 50 and the second disk ntfs3: its delete makes a version without the name, no line
	# (test_on_a_pool_a_long_name_the_version_never_held_is_still_left_out_when_it_is_deleted pins a name the version never held)
	disks = pool_of_types(job, fake_pool, name_limited_vault, 'xfs', 'xfs')
	held = os.fsdecode(b'\xe9' * 60)
	seed_monitor(job, {'a.txt': 'a', held: 'l'})
	run_backup(job)
	assert version_names(job, 0) == sorted(['a.txt', held])
	name_limited_vault.reported = 50
	retyped(fake_pool, name_limited_vault, disks[1], 'ntfs3')
	path = os.path.join(job.monitor, held)
	capsys.readouterr()
	os.remove(path)
	versions = shown_failure(watched, job, ('delete', path))
	assert len(versions) == 2 and version_names(job, 1) == ['a.txt'] and history_of(job, path)[0] == (1, 'delete')
	assert name_lines(capsys, name_limited_vault) == {} and rule_reads == []
	assert probes(name_limited_vault) == [] and disk_writes(name_limited_vault, disks) == []


@pytest.mark.parametrize('kind', ['file', 'folder'])
def test_on_a_pool_a_held_long_name_moved_to_a_short_one_leaves_the_version_past_a_fallen_limit(job, fake_pool, name_limited_vault, capsys, kind):
	# FAILS on cefbb25: the move's source, a name of 60 bytes, is kept in the version by the limit (a move whose source is refused is the delete
	# of its source, left out, and the copy of its target), so the next version holds both names, with the limit's line. The same name backed
	# up at the fixture's 100, then the pool's reported limit lowered to 50 (the refusal stays at 100): its move to a short name (a folder
	# with a file under it, for 'folder') is renamed in the version, the old name gone, no line
	fake_pool.add(job.vault, ['a', 'b'])
	name = 'm' * 60
	seed_monitor(job, {'a.txt': 'a', **({name: 'first'} if kind == 'file' else {f'{name}/x': 'first'})})
	run_backup(job)
	name_limited_vault.reported = 50
	old, new = os.path.join(job.monitor, name), os.path.join(job.monitor, 'short')
	os.rename(old, new)
	capsys.readouterr()
	versions = watched(job, ('move', new + ('/' if kind == 'folder' else ''), old + ('/' if kind == 'folder' else '')))
	inside = ['short', 'short/x'] if kind == 'folder' else ['short']
	assert len(versions) == 2 and version_names(job, 1) == ['a.txt'] + inside
	assert read(os.path.join(versions[-1], 'short', 'x') if kind == 'folder' else os.path.join(versions[-1], 'short')) == 'first'
	assert name_lines(capsys, name_limited_vault) == {} and not tracked(job, name + ('/' if kind == 'folder' else ''))


def test_on_a_pool_a_long_name_the_version_never_held_is_still_left_out_when_it_is_deleted(job, fake_pool, name_limited_vault, capsys):
	# pin: the exemption is for a name the version holds. A name of 101 bytes, past the fixture's limit of 100, created and left out with its
	# line (a batch with a sibling's change), then deleted: the version has nothing of it to remove, so its delete is dropped with no line,
	# and the batch that holds a sibling's change makes its version as for any other
	fake_pool.add(job.vault, ['a', 'b'])
	seed_monitor(job, {'a.txt': 'a'})
	run_backup(job)
	long = os.path.join(job.monitor, 'f' * 101)
	write(long, 'f')
	sibling = os.path.join(job.monitor, 'a.txt')
	write(sibling, 'a2')
	capsys.readouterr()
	versions = watched(job, ('create', long), ('modify', sibling))
	assert len(versions) == 2 and version_names(job, 1) == ['a.txt'] and name_lines(capsys, name_limited_vault) == lines_of(long)
	os.remove(long)
	write(sibling, 'a3')
	capsys.readouterr()
	versions = watched(job, ('delete', long), ('modify', sibling))
	assert len(versions) == 3 and version_names(job, 2) == ['a.txt'] and read(os.path.join(versions[-1], 'a.txt')) == 'a3'
	assert name_lines(capsys, name_limited_vault) == {}


def test_on_a_pool_of_xfs_disks_a_name_that_is_not_utf8_is_backed_up_within_the_limit_and_left_out_past_it(job, fake_pool, name_limited_vault,
		rule_reads, capsys):
	# FAILS on 861e975: it asks each disk by a probe in its place of the job vault's staging, which it makes there (disk_writes() lists the mkdir and
	# the folders left). A pool of two xfs disks: the short name is backed up, with no line, in the first version and in a batch that changes it;
	# the long one, 101 bytes against the pool's limit of 100, is left out by the limit, as before, with the limit's line. No read of the
	# mount table for the rule, nothing probed or written on a disk
	disks = pool_of_types(job, fake_pool, name_limited_vault, 'xfs', 'xfs')
	seed_monitor(job, {'a.txt': 'a', SHORT_NOT_UTF8: 's', LONG_NOT_UTF8: 'l'})
	short, long = os.path.join(job.monitor, SHORT_NOT_UTF8), os.path.join(job.monitor, LONG_NOT_UTF8)
	capsys.readouterr()
	shown_failure(run_backup, job)
	assert version_names(job, 0) == sorted(['a.txt', SHORT_NOT_UTF8]) and name_lines(capsys, name_limited_vault) == lines_of(long)
	assert probes(name_limited_vault) == [] and disk_writes(name_limited_vault, disks) == [] and rule_reads == []
	write(short, 's2')
	versions = shown_failure(watched, job, ('modify', short))
	assert len(versions) == 2 and read(os.path.join(versions[-1], SHORT_NOT_UTF8)) == 's2' and name_lines(capsys, name_limited_vault) == {}
	assert probes(name_limited_vault) == [] and disk_writes(name_limited_vault, disks) == [] and rule_reads == []


def test_on_a_pool_the_rule_reads_no_mount_table_for_a_name_of_valid_utf8(job, fake_pool, name_limited_vault, rule_reads, capsys):
	# pin (passes on 861e975 too): as there, the pool's reported limit decides alone for a name of valid UTF-8, on a pool of two ntfs3 disks: names of accented
	# Latin, CJK and an emoji within the limit are backed up, a 101-byte ASCII name past it is left out with the limit's line; and a batch
	# changing them, and one changing a.txt alone, commit. No batch reads the mount table for the rule, probes or writes on a disk
	disks = pool_of_types(job, fake_pool, name_limited_vault, 'ntfs3', 'ntfs3')
	valid = ['café', '文字.txt', '\U0001f600', 'é' * 50]
	seed_monitor(job, {**{name: name for name in valid}, 'f' * 101: 'f', 'a.txt': 'a'})
	capsys.readouterr()
	run_backup(job)
	assert version_names(job, 0) == sorted(valid + ['a.txt']) and name_lines(capsys, name_limited_vault) == lines_of(os.path.join(job.monitor, 'f' * 101))
	for name in valid:
		write(os.path.join(job.monitor, name), name + '2')
	versions = watched(job, *(('modify', os.path.join(job.monitor, name)) for name in valid))
	assert len(versions) == 2 and all(read(os.path.join(versions[-1], name)) == name + '2' for name in valid)
	write(os.path.join(job.monitor, 'a.txt'), 'a2')
	versions = watched(job, ('modify', os.path.join(job.monitor, 'a.txt')))
	assert len(versions) == 3 and read(os.path.join(versions[-1], 'a.txt')) == 'a2' and name_lines(capsys, name_limited_vault) == {}
	assert rule_reads == [] and probes(name_limited_vault) == [] and disk_writes(name_limited_vault, disks) == []


@pytest.mark.parametrize('where', ['at the job vault', 'beside it'])
def test_on_a_pool_a_disk_mounted_under_a_branch_counts_at_the_job_vaults_place_and_not_beside_it(job, fake_pool, name_limited_vault, rule_reads,
		capsys, where):
	# FAILS on 861e975: it asks each disk by a probe in its place of the job vault's staging, which the fake disks take: 'at the job vault', V0
	# holds the name, with no line; 'beside it', the probe makes staging on each disk. A pool of two xfs
	# disks, an ntfs3 disk mounted under the first: at the job vault's place on it (a disk nested under a branch, which a write to the job
	# vault there reaches), the short name is left out with its line, naming that disk; beside it (another folder of the branch), the name is
	# backed up, with no line. No read of the mount table for the rule, nothing probed or written on a disk
	disks = pool_of_types(job, fake_pool, name_limited_vault, 'xfs', 'xfs')
	place = os.path.join(disks[0], job.job_name if where == 'at the job vault' else 'other')
	nested = fake_pool.add_mount(place, 'ntfs3')
	name_limited_vault.on_disks.clear()
	seed_monitor(job, {'a.txt': 'a', SHORT_NOT_UTF8: 's'})
	capsys.readouterr()
	shown_failure(run_backup, job)
	if where == 'at the job vault':
		assert version_names(job, 0) == ['a.txt']
		assert name_lines(capsys, name_limited_vault) == lines_of(os.path.join(job.monitor, SHORT_NOT_UTF8), cause=unstored_on_disk_line('ntfs3', nested))
	else:
		assert version_names(job, 0) == sorted(['a.txt', SHORT_NOT_UTF8]) and name_lines(capsys, name_limited_vault) == {}
	assert probes(name_limited_vault) == [] and rule_reads == []
	assert [(call, path) for call, path in name_limited_vault.on_disks if call not in LOOKS] == []


def test_on_a_pool_a_disk_mounted_above_the_job_vaults_place_below_the_branch_counts(job, fake_pool, rule_reads, capsys):
	# FAILS on 861e975 (it asks each disk by a probe, which the fake disks take: V0 holds the name, with no line). A typed mount
	# at an ancestor of the job vault's place on a branch, below the branch (the deepest mount at or above the place, mount_fingerprint()), counts,
	# as one at the place does, and a match on the place alone would miss it. A pool of two xfs disks over a vault folder, the job vault a folder
	# deeper (<pool>/sub/job), an ntfs3 disk mounted at <first disk>/sub: the short name is left out with its line, naming that mount
	deep = job._replace(vault=os.path.join(job.vault, 'sub'), job_vault=os.path.join(job.vault, 'sub', 'job'))
	os.makedirs(deep.vault)
	disks = fake_pool.add(job.vault, ['a', 'b'], ['xfs', 'xfs'])
	nested = fake_pool.add_mount(os.path.join(disks[0], 'sub'), 'ntfs3')
	seed_monitor(deep, {'a.txt': 'a', SHORT_NOT_UTF8: 's'})
	capsys.readouterr()
	shown_failure(run_backup, deep)
	assert version_names(deep, 0) == ['a.txt']
	assert name_lines(capsys) == lines_of(os.path.join(deep.monitor, SHORT_NOT_UTF8), cause=unstored_on_disk_line('ntfs3', nested))
	assert rule_reads == []


@pytest.mark.parametrize('unread', ['the table', "the batch's table", "the pool's list"])
def test_on_a_pool_a_mount_table_that_cannot_be_read_fails_the_attempt(job, fake_pool, name_limited_vault, rule_reads, capsys, unread):
	# FAILS on 125bf1b at the last batch, whose rule reads the table of its own (once); the failed attempts are a pin of what stops them, which is not the rule: it
	# goes by the batch's table and the guard's disks, which the daemon reads before the batch and hands on, so it leaves the name out. On a pool of an xfs disk and an
	# ntfs3 one, the vault scanned, its database opened and the table, the guard and the monitored root's mount taken while all could be read, as the daemon holds them:
	# [the table] no read of it answers (EACCES): the step's check of the pool fails the attempt with that;
	# [the batch's table] its one read found nothing, the guard having taken the pool before it, as in the daemon: the look at the monitored root's mount does; [the
	# pool's list] the disks cannot be listed (ENOTSUP): the pool's check does. Not as permanent, nothing committed, nothing of the name in the vault or on a disk. Once all
	# is read, the next attempt, a full comparison, leaves the name out with its line and makes no version, as it changes
	# nothing else. The monitored root's mtime is put back after the name is made: a full comparison compares it with V0's record of the root,
	# which only a vault that can keep that record has (trusted.* attributes: root, as the test VM runs, can; the container's uid cannot), and
	# one that has it makes a version naming the root, whose mtime the left-out file moved (the VM's run of 2026-12-09: V1, 0 entries)
	disks = pool_of_types(job, fake_pool, name_limited_vault, 'xfs', 'ntfs3')
	seed_monitor(job, {'a.txt': 'a'})
	versions = run_backup(job)
	short = os.path.join(job.monitor, SHORT_NOT_UTF8)
	root = os.stat(job.monitor)
	write(short, 's')
	os.utime(job.monitor, ns=(root.st_atime_ns, root.st_mtime_ns))
	table = rv.read_mount_table()
	held = {'vaultInfo': rv.get_vault_info(job_vault_path=job.job_vault), 'manifest': rv.VaultManifest(job.job_vault), 'mount_table': table,
		'root_mount': rv.mount_fingerprint(table, os.path.realpath(job.monitor)), 'pool_guard': rv.PoolGuard([job.job_vault, job.monitor], mount_table=table, vault=job.job_vault)}
	if unread == 'the table':
		rule_reads.raising = OSError(errno.EACCES, os.strerror(errno.EACCES), rv.MOUNTINFO_PATH)
		reason = f'the mount table cannot be read: {os.strerror(errno.EACCES)}'
	elif unread == "the batch's table":
		held.update(mount_table=[])
		reason = f'the monitored filesystem changed under {job.monitor}'
	else:
		fake_pool.unreadable(job.vault)
		reason = f'the disks of pool {os.path.realpath(job.vault)} cannot be listed: {os.strerror(errno.ENOTSUP)}'
	capsys.readouterr()
	with pytest.raises(rv.JobFailure) as failure:
		watched(job, ('create', short), **held)
	held['manifest'].close()
	assert not failure.value.permanent and str(failure.value) == reason and committed_versions(job) == versions
	assert not [name for _, folders, files in os.walk(job.job_vault) for name in folders + files if name == SHORT_NOT_UTF8]
	rule_reads.raising = None
	fake_pool.unreadable_pools.clear()
	capsys.readouterr()
	assert shown_failure(run_backup, job) == versions and rule_reads == []
	assert name_lines(capsys, name_limited_vault) == lines_of(short, cause=unstored_on_disk_line('ntfs3', disks[1]))
	assert probes(name_limited_vault) == [] and disk_writes(name_limited_vault, disks) == []


@pytest.mark.parametrize('problem', [None, 'disk /mnt/disk2 of pool /srv/pool is not mounted'], ids=['no problem', 'a disk missing'])
def test_on_a_pool_that_lists_no_disks_a_name_that_is_not_utf8_is_judged_by_the_limit(tmp_path, problem):
	# FAILS on 125bf1b, whose rule fails the attempt itself (PoolNotReady, the pool's problem, or that it lists none). A pool whose state, as the step's guard took
	# it, lists no disks, the batch's table read: no disk of it is one that cannot store the name, so the pool's limit decides. The attempt goes no further where the
	# pool has a problem (the test above); with none, a pool of no disks has no job vault to write in
	state = rv.PoolState('/srv/pool', (), problem, '9')
	names = rv.VaultNames(str(tmp_path), True, SimpleNamespace(state_of=lambda path: state, tell=None), mount_table=rv.current_mount_table())
	assert names.refused('café/文字') is None and names.refused('d/' + SHORT_NOT_UTF8) is None and names.disk is None
	names.limit = names.threshold = 3
	assert names.refused('d/' + SHORT_NOT_UTF8) == "a name in its path is longer than the limit of 3 the vault's filesystem reports"


# ---- round 0.56, spec section 3: off a pool, on a vault the mount table types ntfs3 or fuseblk (ntfs-3g's), a name of a class NTFS refuses when
# mounted with windows_names (a reserved character, a control character, a last space or dot, a device name) is asked of the vault by one probe
# a batch for its class, of a fixed name of the class, and left out with Q60's cannot-store line where the vault refuses it. The vault's folder is
# typed in a fake mount table (FakePool.add_mount()); name_limited_vault()'s windows stands in for the option, with rules of its own
# (WINDOWS_CLASSES)

# a name of each class, as the tests met them in the test VM (N1): a reserved character, a last dot, a device name with an extension, a control
# character
RESERVED_NAMES = ['a:b', 'x.', 'CON.txt', 'c\x01']
# the name each class's probe asks about (spec section 3), as probes() lists them: one a batch for each class the batch meets
CLASS_PROBES = {'character': 'a:b', 'control': 'a\x01', 'last': 'a.', 'device': 'CON'}


def ntfs_typed(job, fake_pool, vault, windows, fstype='ntfs3'):
	'''The job's vault folder made a mount of fstype (ntfs3, or fuseblk, ntfs-3g's) in the fake mount table, and vault's windows set (name_limited_vault()).'''
	fake_pool.add_mount(job.vault, fstype)
	vault.windows = windows


def in_monitor(job, *rels) -> list:
	'''The monitored paths of rels.'''
	return [os.path.join(job.monitor, rel) for rel in rels]


@pytest.mark.parametrize('fstype', ['ntfs3', 'fuseblk', 'fuse'])
def test_reserved_names_on_an_ntfs_vault_are_left_out_after_one_probe_a_class(job, fake_pool, name_limited_vault, capsys, fstype):
	# FAILS on 4f13afe (Task 9's base, as on 0.55.9): it asks nothing of a name of valid UTF-8 within the threshold, so the first version fails,
	# on both types, with a raw OSError: [Errno 22] Invalid argument: '<V0>/a:b' out of finish_copies() (TreeWriter.place()'s replace_entry(),
	# the rename of the copy into place; which refused copy fails first follows the listing order, so the path quoted may be another's).
	# On a vault typed ntfs3, or fuseblk (ntfs-3g's), or fuse (ntfs-3g's straight on an image file), that refuses every class: a first version of a:b, x., CON.txt, c and 0x01, and ok holds ok
	# alone, four lines, four probes, one a class; a later batch making a folder d:e holding f and changing ok commits ok's change and leaves the
	# folder out whole, with one line, its class asked once
	ntfs_typed(job, fake_pool, name_limited_vault, True, fstype)
	seed_monitor(job, {**{name: name for name in RESERVED_NAMES}, 'ok': 'ok'})
	capsys.readouterr()
	shown_failure(run_backup, job)
	assert version_names(job, 0) == ['ok']
	assert name_lines(capsys, name_limited_vault) == lines_of(*in_monitor(job, *RESERVED_NAMES), cause=cannot_store_line(errno.EINVAL))
	assert probes(name_limited_vault) == sorted(CLASS_PROBES.values())
	folder, ok = in_monitor(job, 'd:e', 'ok')
	os.mkdir(folder)
	write(os.path.join(folder, 'f'), 'f')
	write(ok, 'ok2')
	versions = shown_failure(watched, job, ('create', folder + '/'), ('create', os.path.join(folder, 'f')), ('modify', ok))
	assert len(versions) == 2 and version_names(job, 1) == ['ok'] and read(os.path.join(versions[-1], 'ok')) == 'ok2'
	assert name_lines(capsys, name_limited_vault) == lines_of(folder, cause=cannot_store_line(errno.EINVAL))
	assert probes(name_limited_vault) == ['a:b']


@pytest.mark.parametrize('fstype', ['ntfs3', 'fuseblk'])
def test_a_vault_taking_reserved_names_backs_them_up(job, fake_pool, name_limited_vault, capsys, fstype):
	# FAILS on 4f13afe: by its probe count, on both types: assert [] == ['CON', 'a\x01', 'a.', 'a:b'] (it asks nothing; all is backed up there
	# too).
	# An NTFS-typed vault that takes every name (ntfs3 without windows_names, its default): the first version holds the four names and ok, with no
	# line, one probe a class; a batch changing each backs each up, each class asked once again
	ntfs_typed(job, fake_pool, name_limited_vault, False, fstype)
	seed_monitor(job, {**{name: name for name in RESERVED_NAMES}, 'ok': 'ok'})
	capsys.readouterr()
	shown_failure(run_backup, job)
	assert version_names(job, 0) == sorted(RESERVED_NAMES + ['ok']) and name_lines(capsys, name_limited_vault) == {}
	assert probes(name_limited_vault) == sorted(CLASS_PROBES.values())
	for path in in_monitor(job, *RESERVED_NAMES):
		write(path, 'changed')
	versions = shown_failure(watched, job, *(('modify', path) for path in in_monitor(job, *RESERVED_NAMES)))
	assert len(versions) == 2 and all(read(os.path.join(versions[-1], name)) == 'changed' for name in RESERVED_NAMES)
	assert name_lines(capsys, name_limited_vault) == {} and probes(name_limited_vault) == sorted(CLASS_PROBES.values())


def test_an_xfs_typed_vault_probes_no_reserved_name(job, name_limited_vault, monkeypatch, capsys):
	# pin: passes on 4f13afe, which reads the table 3 times in the first version and 4 in a later batch, as here: the rule takes the batch's
	# table and reads none of its own.
	# A vault whose mount the table types xfs, which takes every name: the four names and ok backed up in the first version and in a batch
	# changing each, with no line, no probe and no search of the classes' pattern; each batch reads the mount table as many times as 0.55.9 does
	table = rv.read_mount_table() + [(os.path.realpath(job.vault), (b'9001', b'0:91', b'/', b'/dev/fake', b'xfs'))]
	reads, searches = [], []
	def current_mount_table():
		reads.append(None)
		return list(table)
	monkeypatch.setattr(rv, 'current_mount_table', current_mount_table)
	# raising=False: 0.55.9 has no such pattern, and searches none
	monkeypatch.setattr(rv, 'WINDOWS_RESERVED_ANY', SimpleNamespace(search=lambda rel: searches.append(rel)), raising=False)
	seed_monitor(job, {**{name: name for name in RESERVED_NAMES}, 'ok': 'ok'})
	capsys.readouterr()
	shown_failure(run_backup, job)
	assert version_names(job, 0) == sorted(RESERVED_NAMES + ['ok']) and name_lines(capsys, name_limited_vault) == {}
	assert probes(name_limited_vault) == [] and searches == [] and len(reads) == 3
	reads.clear()
	for path in in_monitor(job, *RESERVED_NAMES):
		write(path, 'changed')
	versions = shown_failure(watched, job, *(('modify', path) for path in in_monitor(job, *RESERVED_NAMES)))
	assert len(versions) == 2 and all(read(os.path.join(versions[-1], name)) == 'changed' for name in RESERVED_NAMES)
	assert name_lines(capsys, name_limited_vault) == {} and probes(name_limited_vault) == [] and searches == [] and len(reads) == 4


def test_on_a_pool_of_xfs_and_ntfs3_a_reserved_name_is_judged_as_today(job, fake_pool, name_limited_vault, rule_reads, capsys):
	# pin: passes on 4f13afe.
	# A pool of an xfs disk and an ntfs3 one, whose create lands where it takes the name (the stand-in's windows off; it never refuses a create
	# on a disk): no class is asked on a pool, where a probe would land where the create policy puts it, so a:b is judged by the pool's limit
	# alone, as on 0.55.9: backed up in the first version and in a batch changing it, with no line, no probe, no read of the mount table for the
	# rule and no write on a disk. This does not isolate the daemon's own rule for a pool (VaultNames takes no mount's type for a pooled
	# vault): the vault's mount here is the pool's, fuse.mergerfs, which is outside NAMES_AS_UTF16 whatever the rule did, and an ntfs3 mount made
	# deeper (at the job vault) makes the vault no pool's, the deepest mount deciding both. The pool tests of the VM gate (ntfs_listed(), with a
	# real pool) are what ask the rule itself
	disks = pool_of_types(job, fake_pool, name_limited_vault, 'xfs', 'ntfs3')
	seed_monitor(job, {'a:b': 'a', 'ok': 'ok'})
	capsys.readouterr()
	shown_failure(run_backup, job)
	assert version_names(job, 0) == ['a:b', 'ok'] and name_lines(capsys, name_limited_vault) == {}
	write(os.path.join(job.monitor, 'a:b'), 'a2')
	versions = shown_failure(watched, job, ('modify', os.path.join(job.monitor, 'a:b')))
	assert len(versions) == 2 and read(os.path.join(versions[-1], 'a:b')) == 'a2' and name_lines(capsys, name_limited_vault) == {}
	assert probes(name_limited_vault) == [] and rule_reads == [] and disk_writes(name_limited_vault, disks) == []


def test_reserved_names_are_matched_per_part(job, fake_pool, name_limited_vault, capsys):
	# FAILS on 4f13afe: the first version's walk makes the folder x. (the first refused name it meets, which the listing order decides) and fails
	# with a raw OSError: [Errno 22] Invalid argument: '<V0>/x.'.
	# On an ntfs3-typed vault refusing every class, a name is judged by each part of its path alone, the whole part: a.con, x-CON and a.b are
	# backed up; the folders x. and CON.txt are left out with all under them (x./f, CON.txt/f), one line each, and so are d/CON, d/CON.txt and
	# d/x. beside the folder d they are in, which is backed up, in the first version; and in a batch, a folder y. holding g and a file e/NUL.x
	# made beside a change of a.b: the change committed, the two left out, one line each. The two classes met asked once a batch
	ntfs_typed(job, fake_pool, name_limited_vault, True)
	taken, refused = ['a.con', 'x-CON', 'a.b'], ['x./f', 'CON.txt/f', 'd/CON', 'd/CON.txt', 'd/x.']
	seed_monitor(job, {rel: rel for rel in taken + refused})
	capsys.readouterr()
	shown_failure(run_backup, job)
	assert version_names(job, 0) == sorted(taken + ['d'])
	assert name_lines(capsys, name_limited_vault) == lines_of(*in_monitor(job, 'x.', 'CON.txt', 'd/CON', 'd/CON.txt', 'd/x.'), cause=cannot_store_line(errno.EINVAL))
	assert probes(name_limited_vault) == ['CON', 'a.']
	folder, file, change = in_monitor(job, 'y.', 'e/NUL.x', 'a.b')
	os.mkdir(folder)
	write(os.path.join(folder, 'g'), 'g')
	os.mkdir(os.path.dirname(file))
	write(file, 'n')
	write(change, 'a.b2')
	versions = shown_failure(watched, job, ('create', folder + '/'), ('create', os.path.join(folder, 'g')), ('create', os.path.dirname(file) + '/'),
		('create', file), ('modify', change))
	assert len(versions) == 2 and version_names(job, 1) == sorted(taken + ['d', 'e']) and read(os.path.join(versions[-1], 'a.b')) == 'a.b2'
	assert name_lines(capsys, name_limited_vault) == lines_of(folder, file, cause=cannot_store_line(errno.EINVAL))
	assert probes(name_limited_vault) == ['CON', 'a.']


def test_an_unreadable_mount_table_turns_the_reserved_rule_off(job, fake_pool, name_limited_vault, monkeypatch, capsys):
	# pin: passes on 4f13afe, which reads no type.
	# On an ntfs3-typed vault whose mount table the batch cannot read (current_mount_table() gives [], as it does for a table it cannot read): no
	# TypeError, and no class is asked. With the stand-in's windows off, d/a:b and ok are backed up in the first version, with no probe; with it
	# on, a batch making c:d beside a change of ok writes c:d, which the vault refuses, so the attempt fails with the raw error, as on 0.55.9,
	# nothing committed. a:b is under a folder, so that V0's top holds no refused name: the hand-over's forward links of V0's top-level names
	# are accepted, and the failure is the write of c:d (final review, t14-3: a:b at the top failed the attempt at its forward link)
	ntfs_typed(job, fake_pool, name_limited_vault, False)
	monkeypatch.setattr(rv, 'current_mount_table', lambda: [])
	seed_monitor(job, {'d/a:b': 'a', 'ok': 'ok'})
	capsys.readouterr()
	versions = shown_failure(run_backup, job)
	assert version_names(job, 0) == ['d', 'd/a:b', 'ok'] and name_lines(capsys, name_limited_vault) == {} and probes(name_limited_vault) == []
	name_limited_vault.windows = True
	new, ok = in_monitor(job, 'c:d', 'ok')
	write(new, 'c')
	write(ok, 'ok2')
	with pytest.raises(OSError) as failure:
		watched(job, ('create', new), ('modify', ok))
	assert failure.value.errno == errno.EINVAL, failure.value
	assert committed_versions(job) == versions and probes(name_limited_vault) == []


@pytest.mark.parametrize('refuses', ['character', 'device'])
def test_each_class_is_judged_by_its_own_probe(job, fake_pool, name_limited_vault, capsys, refuses):
	# FAILS on 4f13afe: the first version fails with a raw OSError: [Errno 22] Invalid argument: '<V0>/a:b' ('character') or '<V0>/CON'
	# ('device'), out of finish_copies() (the first refused name its copies meet, which the listing order decides).
	# On an ntfs3-typed vault that refuses one class and takes the others (a reserved character refused and a device name taken, and the
	# reverse): a:b, CON and CON.a:b, a name of both classes, are judged by their classes' answers, each class asked once: CON.a:b left out
	# whichever refuses; CON:x, whose device name has neither a dot nor its name's end after it, is of the character class alone (ntfs3's rule,
	# and Step 0's CONx and CON1, taken), so it is left out only where that class is refused
	ntfs_typed(job, fake_pool, name_limited_vault, {refuses})
	names = ['a:b', 'CON', 'CON.a:b', 'CON:x', 'ok']
	out = {'character': ['a:b', 'CON.a:b', 'CON:x'], 'device': ['CON', 'CON.a:b']}[refuses]
	seed_monitor(job, {name: name for name in names})
	capsys.readouterr()
	shown_failure(run_backup, job)
	assert version_names(job, 0) == sorted(set(names) - set(out))
	assert name_lines(capsys, name_limited_vault) == lines_of(*in_monitor(job, *out), cause=cannot_store_line(errno.EINVAL))
	assert probes(name_limited_vault) == ['CON', 'a:b']


def test_a_long_name_with_a_colon_on_a_mount_taking_colons_keeps_the_limit_line(job, fake_pool, name_limited_vault, capsys):
	# pin: passes on 4f13afe, which asks such a name by its own probe as here.
	# On an ntfs3-typed vault that takes colons (the other classes refused), a name of 201 bytes holding a colon, past the limit of 100 it
	# reports, is asked by its own probe and left out with the limit's line, as on 0.55.9: a class's answer only ever adds a refusal, and is not
	# asked for a name past the threshold, whose own probe answers for it
	ntfs_typed(job, fake_pool, name_limited_vault, {'control', 'last', 'device'})
	long = 'c:' + 'x' * 199
	seed_monitor(job, {long: 'l', 'ok': 'ok'})
	capsys.readouterr()
	shown_failure(run_backup, job)
	assert version_names(job, 0) == ['ok'] and name_lines(capsys, name_limited_vault) == lines_of(os.path.join(job.monitor, long))
	assert probes(name_limited_vault) == [long]


def test_a_wine_dosdevices_folder_on_an_ntfs_vault(job, fake_pool, name_limited_vault, capsys):
	# FAILS on 4f13afe: the first version fails with a raw OSError: [Errno 22] Invalid argument: '<V0>/dosdevices/c:'.
	# Review Focus 1: a Wine prefix's dosdevices folder, whose links are named for drives and ports (c: to ../drive_c, z: to /, com1 to com12 to
	# /dev/ttyS0 to /dev/ttyS11), on an ntfs3-typed vault refusing every class: c:, z: and com1 to com9 are left out, one line each; com10 to
	# com12, no device names, are backed up as the links they are; two probes, the character class's and the device class's
	ntfs_typed(job, fake_pool, name_limited_vault, True)
	folder = os.path.join(job.monitor, 'dosdevices')
	os.makedirs(os.path.join(job.monitor, 'drive_c'))
	os.makedirs(folder)
	links = {'c:': '../drive_c', 'z:': '/', **{f'com{n}': f'/dev/ttyS{n - 1}' for n in range(1, 13)}}
	for name, text in links.items():
		os.symlink(text, os.path.join(folder, name))
	capsys.readouterr()
	versions = shown_failure(run_backup, job)
	kept = ['com10', 'com11', 'com12']
	assert version_names(job, 0) == sorted(['dosdevices', 'drive_c'] + [f'dosdevices/{name}' for name in kept])
	assert all(os.readlink(os.path.join(versions[-1], 'dosdevices', name)) == links[name] for name in kept)
	assert name_lines(capsys, name_limited_vault) == lines_of(*(os.path.join(folder, name) for name in links if name not in kept),
		cause=cannot_store_line(errno.EINVAL))
	assert probes(name_limited_vault) == ['CON', 'a:b']


def test_mac_icon_files_are_left_out_after_one_probe(job, fake_pool, name_limited_vault, capsys):
	# FAILS on 4f13afe: the first version fails with a raw OSError: [Errno 22] Invalid argument: '<V0>/A/Icon\x0d' (shown()).
	# Review Focus 2: macOS's custom-icon file, Icon and a carriage return, in three folders beside other files, on an ntfs3-typed vault refusing
	# every class: each left out, its line printing the carriage return as \x0d through shown() (no raw carriage return in the output), after one
	# probe, the control class's; the rest backed up
	ntfs_typed(job, fake_pool, name_limited_vault, True)
	folders = ['A', 'B', 'B/C']
	seed_monitor(job, {**{f'{folder}/Icon\r': '' for folder in folders}, **{f'{folder}/f': folder for folder in folders}})
	capsys.readouterr()
	shown_failure(run_backup, job)
	out = capsys.readouterr()
	assert '\r' not in out.out + out.err
	assert version_names(job, 0) == sorted(folders + [f'{folder}/f' for folder in folders])
	icons = in_monitor(job, *(f'{folder}/Icon\r' for folder in folders))
	assert name_lines(SimpleNamespace(readouterr=lambda: out), name_limited_vault) == lines_of(*icons, cause=cannot_store_line(errno.EINVAL))
	assert all(rv.shown(icon).endswith('Icon\\x0d') for icon in icons)
	assert probes(name_limited_vault) == ['a\x01']


# ---- a vault on a Windows share: a mount without posix refuses every name holding a backslash, at a look as at a create, and takes the other
# reserved characters, which its client sends as others (read in the kernel's source, 7.0). systemd ships unit files with such names

@pytest.fixture
def share(job, fake_pool, name_limited_vault):
	'''name_limited_vault() as such a share, typed by share(fstype).'''
	name_limited_vault.no_backslash, name_limited_vault.reported, name_limited_vault.refuse_over = True, 255, 255
	def typed(fstype='cifs'):
		ntfs_typed(job, fake_pool, name_limited_vault, False, fstype)
		return name_limited_vault
	return typed


@pytest.mark.parametrize('fstype', ['cifs', 'smb3'])
def test_on_a_share_a_backslash_name_is_left_out_and_the_rest_is_backed_up(job, share, capsys, fstype):
	# FAILS: no version is ever made
	vault, cause = share(fstype), cannot_store_line(errno.EINVAL)
	unit, folder, ok = in_monitor(job, 'units/dev-disk-by\\x2duuid.swap', 'd\\e', 'ok')
	seed_monitor(job, {'units/dev-disk-by\\x2duuid.swap': 'u', 'd\\e/f': 'f', 'a:b': 'colon', 'ok': 'ok'})
	capsys.readouterr()
	shown_failure(run_backup, job)
	assert version_names(job, 0) == ['a:b', 'ok', 'units']
	assert name_lines(capsys, vault) == lines_of(unit, folder, cause=cause) and probes(vault) == ['a:b', 'a\\b']
	# a batch of events in the folder left out, new entries in it among them, stops nothing either
	new = os.path.join(folder, 'new')
	os.mkdir(new)
	write(os.path.join(new, 'g'), 'g')
	write(ok, 'ok2')
	versions = shown_failure(watched, job, ('create', new + '/'), ('create', os.path.join(new, 'g')), ('attrib', folder + '/'), ('modify', ok))
	assert len(versions) == 2 and version_names(job, 1) == ['a:b', 'ok', 'units'] and read(os.path.join(versions[-1], 'ok')) == 'ok2'
	assert set(name_lines(capsys, vault).values()) == {cause} and probes(vault) == ['a\\b']


def test_on_a_share_a_backslash_name_renamed_to_a_plain_one_is_backed_up_and_its_delete_stops_nothing(job, share, capsys):
	# FAILS: no version is ever made
	vault = share()
	seed_monitor(job, {'p/a\\b': 'a', 'p/c\\d': 'c', 'ok': 'ok'})
	shown_failure(run_backup, job)
	old, plain, gone, ok = in_monitor(job, 'p/a\\b', 'p/ab', 'p/c\\d', 'ok')
	os.rename(old, plain)
	os.remove(gone)
	write(ok, 'ok2')
	capsys.readouterr()
	versions = shown_failure(watched, job, ('move', plain, old), ('delete', gone), ('modify', ok))
	assert len(versions) == 2 and version_names(job, 1) == ['ok', 'p', 'p/ab'] and read(os.path.join(versions[-1], 'p/ab')) == 'a'
	assert set(name_lines(capsys, vault)) <= set(lines_of(old, gone))
	# and nothing is left for the comparison of the whole tree
	assert shown_failure(run_backup, job) == versions


def test_a_name_the_vault_answers_not_found_for_is_left_out(job, share, capsys):
	# FAILS: JobFailure: cannot ask the filesystem of <job vault> whether it takes a name of 8 bytes: No such file or directory
	# A server that finds a name invalid answers so, and the client gives it as ENOENT (fs/smb/common/smb2status.h, read)
	vault = share()
	vault.not_utf8 = errno.ENOENT
	seed_monitor(job, {SHORT_NOT_UTF8: 'c', 'ok': 'ok'})
	capsys.readouterr()
	shown_failure(run_backup, job)
	assert version_names(job, 0) == ['ok'] and probes(vault) == [SHORT_NOT_UTF8]
	assert name_lines(capsys, vault) == lines_of(*in_monitor(job, SHORT_NOT_UTF8), cause=cannot_store_line(errno.ENOENT))


def test_history_and_restore_of_a_name_a_share_left_out_say_it_was_never_backed_up(job, share, tmp_path, capsys):
	# FAILS: history lists the versions as holding it, down to "oldest kept copy", and restore fails it as "unreadable in the vault", exit 1: the
	# share answers the look at such a name EINVAL, which the commands' walk read as a look that failed
	share()
	seed_monitor(job, {'units/a\\b': 'u', 'd\\e/f': 'f', 'ok': 'ok'})
	shown_failure(run_backup, job)
	write(os.path.join(job.monitor, 'ok'), 'ok2')
	shown_failure(watched, job, ('modify', os.path.join(job.monitor, 'ok')))
	out = str(tmp_path / 'out')
	os.mkdir(out)
	for path in in_monitor(job, 'units/a\\b', 'd\\e', 'd\\e/f'):
		never = rv.shown(f'{path} was never backed up')
		code, lines, err = history_command(job, capsys, path)
		assert (code, lines[1:], err) == (0, [never], ''), path
		assert restore_command(job, capsys, path, out, '--at', '2100-01-01') == (rv.EXIT_USAGE, '', never + '\n'), path
	assert os.listdir(out) == []


@pytest.mark.parametrize('code', [errno.EINVAL, errno.EILSEQ], ids=['EINVAL', 'EILSEQ'])
@pytest.mark.parametrize('rel', ['odd', 'odd/f'])
def test_a_name_of_no_known_kind_that_the_vault_cannot_store_was_never_backed_up(job, tmp_path, monkeypatch, capsys, rel, code):
	# FAILS: history lists each version as `changed`, and restore fails the path as unreadable in the vault: only a name that is not UTF-8, or of a class that Windows reserves, counted as one that the
	# vault's filesystem cannot store. The folder's listing tells, whatever the name is
	seed_monitor(job, {'ok': 'ok'})
	run_backup(job)
	write(os.path.join(job.monitor, 'ok'), 'ok2')
	run_backup(job)
	real = os.lstat
	def lstat(path, *args, **kwargs):
		if isinstance(path, (str, os.PathLike)) and 'odd' in os.path.relpath(os.fspath(path), job.job_vault).split('/'):
			raise OSError(code, os.strerror(code), path)
		return real(path, *args, **kwargs)
	monkeypatch.setattr(os, 'lstat', lstat)
	out = str(tmp_path / 'out')
	os.mkdir(out)
	path, = in_monitor(job, rel)
	exit_code, lines, err = history_command(job, capsys, path)
	assert (exit_code, lines[1:], err) == (0, [f'{path} was never backed up'], '')
	assert restore_command(job, capsys, path, out, '--at', '2100-01-01') == (rv.EXIT_USAGE, '', f'{path} was never backed up\n')
	assert os.listdir(out) == []


@pytest.mark.parametrize('rel', ['Trip: Rome/a.jpg', '10:30.jpg', 'plain/a.jpg'], ids=['below_a_reserved_name', 'a_reserved_name', 'a_plain_name'])
def test_an_entry_its_folder_lists_is_unreadable_though_its_look_answers_einval(job, tmp_path, monkeypatch, capsys, rel):
	# FAILS on the two reserved names: ntfs3 answers EINVAL for a damaged record, of any name, and the walk took it for a name the vault cannot
	# store, so history said that V1 deleted the file and --at restored V0's older copy, exit 0
	seed_monitor(job, {rel: 'old', 'ok': 'ok'})
	run_backup(job)
	write(os.path.join(job.monitor, rel), 'newer')
	versions = run_backup(job)
	bad, real = os.path.join(os.path.realpath(versions[1]), rel), os.lstat
	def lstat(path, *args, **kwargs):
		if isinstance(path, (str, os.PathLike)) and os.path.join(os.path.realpath(os.path.dirname(os.fspath(path))), os.path.basename(os.fspath(path))) == bad:
			raise OSError(errno.EINVAL, os.strerror(errno.EINVAL), path)
		return real(path, *args, **kwargs)
	monkeypatch.setattr(os, 'lstat', lstat)
	out = str(tmp_path / 'out')
	os.mkdir(out)
	path, = in_monitor(job, rel)
	code, lines, err = history_command(job, capsys, path)
	assert not [line for line in lines if 'deleted' in line], (code, lines, err)
	code, stdout, err = restore_command(job, capsys, path, out, '--at', '2100-01-01')
	assert code == 1 and 'unreadable in the vault' in stdout + err and os.listdir(out) == [], (code, stdout, err)


# ---- round 0.56, spec section 4 [Q66 (d), the user's answer of 2026-12-09, "A plain line and the stop"]: a name a version holds that the vault's
# filesystem now refuses (one whose bytes are not UTF-8 on a pool with an NTFS disk, a reserved one off a pool on an NTFS-typed vault, one past a
# pool's fallen limit) still stops each attempt that writes it anew, as on 0.55.9, but the attempt fails with one plain line naming the entry
# and its way out (held_name_line(), at backuper()'s two handlers), in place of a traceback or a wrapper's raw text. name_limited_vault()'s
# writes_only stands in for such a disk: it refuses only a write that makes the name, as the held entry stays readable and removable. It
# refuses by path, whichever disk is first, and the fake pool is never reordered: the way out's change of the pool's order is modelled here by
# turning writes_only and not_utf8 off, and the real change of order is the VM's (tests/test_pool_writer.py)

# the title of the limitation part the plain line names (spec section 7's part (5)), as a literal: the tests check the constant's text too
HELD_TITLE = ('On a mergerfs pool, a name a version holds that the rules now refuse is kept as it is, except its delete and its move to a name '
	'the rules accept')
# a held file's name and a held folder's, whose bytes are not UTF-8, as os.fsdecode() gives them
HELD_FILE, HELD_FOLDER = os.fsdecode(b'caf\xe9'), os.fsdecode(b'd\xff')


def plain_line(entry, strerror='Invalid argument') -> str:
	'''The FAILED reason of an attempt a held name stopped (spec section 4): entry the path the line names, strerror the refusal's words.'''
	return (f"cannot write {rv.shown(entry)} anew: {strerror}; the vault's filesystem (a disk of its pool, on a pool) cannot store that name or a "
		f"link's text holding it; for a name a version holds from before, docs/limitations.md, \"{HELD_TITLE}\", gives the way out")


def an_attempt(job, capsys, change=None):
	'''
	One attempt of the job as run_job() starts it, through backuper() and its handlers: the start's scan, then its first batch, the whole tree's
	comparison; with change, once that batch committed, change() is called, which changes the monitored tree and gives the events of what it
	did, as (event, rel), or (event, rel, source rel) for a move, a folder's rel ending with /, which come as the watcher's would: the
	attempt's second batch, a batch of events (a first batch that does not commit fails the assertion: change() is never called then).
	(its FAILED reason as the daemon prints it, rv.shown(), None when it committed; what was logged meanwhile; its JobControl). One that commits
	is stopped once it has, as its job would wait for events. The reason is shown, as a raw byte in a failed assertion's diff would end a
	worker of pytest-xdist (shown_failure()): the_line() asks whether the reason itself was.
	'''
	control = rv.JobControl(job.job_name)
	control.start_attempt()
	queue, queued, ready = rv.ChangeEventQueue(job.monitor), threading.Event(), threading.Event()
	ready.set()
	thread = threading.Thread(target=rv.backuper, args=(job.job_name, queue, threading.Lock(), job.monitor, job.vault, 'N/A', queued, ready),
		kwargs=dict(job=control), daemon=True)
	capsys.readouterr()
	thread.start()
	ended = lambda: control.committed.is_set() or not thread.is_alive()
	wait_until(ended, timeout=60, message='the attempt neither committed nor ended')
	if change is not None:
		# a first batch that ended otherwise would hand its own outcome back as the second batch's, as the line the caller looks for
		assert control.committed.is_set(), f'the first batch did not commit, so change() never ran: {control.failure and rv.shown(control.failure.reason)}'
	if change is not None:
		control.committed.clear()
		now = time.monotonic()
		for i, (event, rel, *source) in enumerate(change()):
			source = os.path.join(job.monitor, source[0].rstrip('/')) if source else None
			queue.append(rv.ChangeEvent(now + i * 0.001, rel.endswith('/'), event, os.path.join(job.monitor, rel.rstrip('/')), source))
		queued.set()
		wait_until(ended, timeout=60, message='the batch of events neither committed nor ended')
	committed = control.committed.is_set()
	control.fail('the test is over')
	thread.join(timeout=10)
	assert not thread.is_alive()
	out = capsys.readouterr()
	return (None if committed else rv.shown(control.failure.reason)), out.out + out.err, control


def the_line(attempt, entry, strerror='Invalid argument') -> None:
	'''an_attempt()'s attempt failed with the plain line naming entry, given to the job as printed (shown), logged as Job failed, with no traceback.'''
	reason, out, control = attempt
	assert reason == plain_line(entry, strerror)
	printed = control.failure.reason == reason
	assert printed, 'the line holds a raw byte, not shown'
	assert 'Traceback' not in out and f'Job failed: {reason}' in out, out[-4000:]


def stopped_with(job, capsys, entry, strerror='Invalid argument', change=None) -> str:
	'''An attempt (an_attempt(), with change) that fails with the plain line naming entry (the_line()), and makes no version; its log.'''
	versions = committed_versions(job)
	attempt = an_attempt(job, capsys, change)
	the_line(attempt, entry, strerror)
	assert committed_versions(job) == versions
	return attempt[1]


def held_on_a_pool(job, fake_pool, vault, tree, links=None) -> list:
	'''
	V0 of tree (and links, {rel: text}) on a fake pool of two xfs disks, the first then retyped ntfs3 and the pool's create policy ff (every create
	on the NTFS disk, VM N2's shape), vault's writes_only set and not_utf8 EINVAL (ntfs3's answer): what V0 holds whose bytes are not UTF-8 is
	held, as on a pool that gained an NTFS disk. V0's names.
	'''
	disks = pool_of_types(job, fake_pool, vault, 'xfs', 'xfs')
	seed_monitor(job, tree)
	for rel, text in (links or {}).items():
		os.symlink(text, os.path.join(job.monitor, rel))
	shown_failure(run_backup, job)
	retyped(fake_pool, vault, disks[0], 'ntfs3')
	fake_pool.set_option(job.vault, 'category.create', 'ff')
	vault.not_utf8, vault.writes_only = errno.EINVAL, True
	return version_names(job, 0)


def refused_at(vault, call) -> list:
	'''The paths below the job vault of the calls of call name_limited_vault() refused, as rels: the stand-in reached.'''
	return [os.path.relpath(path, vault.job_vault) for made, path in vault.refused if made == call]


def remove(path):
	'''The entry at path gone from the monitored tree, a folder with all under it.'''
	if os.path.isdir(path) and not os.path.islink(path):
		shutil.rmtree(path)
	else:
		os.remove(path)


@pytest.mark.parametrize('kind', ['file', 'link', 'folder'])
def test_a_held_top_level_name_stops_at_the_hand_over_with_the_plain_line(job, fake_pool, name_limited_vault, capsys, kind):
	# FAILS: a raw OSError and a traceback (0.55.9's Job failed line is the traceback of hand_over()'s forward link, OSError: [Errno 22] Invalid
	# argument: '../V1--.../caf\xe9' -> '<job vault>/.reverberator_staging/skel-V0--.../caf\xe9').
	# V0 holds caf\xe9 at the top (a file, a link, or a folder holding x) beside a.txt, on a pool whose first disk is then ntfs3 under ff: a.txt's
	# change fails the attempt at the hand-over's forward link of the held name, with the plain line naming caf\xe9 itself (below its folder,
	# shown), not the skeleton's staged path; no version, the version before whole (its links come before the first rename). The held name's own
	# delete: the same (the stop, until the way out). The stand-in's refusal off for one attempt, as a disk that takes the name first would
	# have it: the delete commits; on again, a later change commits, the newest version no longer holding the name
	tree = {'a.txt': 'a', **({HELD_FILE: 'h'} if kind == 'file' else {f'{HELD_FILE}/x': 'x'} if kind == 'folder' else {})}
	names = held_on_a_pool(job, fake_pool, name_limited_vault, tree, {HELD_FILE: 'a.txt'} if kind == 'link' else None)
	assert HELD_FILE in names
	write(os.path.join(job.monitor, 'a.txt'), 'a2')
	stopped_with(job, capsys, HELD_FILE)
	assert version_names(job, 0) == names
	assert [os.path.basename(rel) for rel in refused_at(name_limited_vault, 'symlink')] == [HELD_FILE]
	remove(os.path.join(job.monitor, HELD_FILE))
	stopped_with(job, capsys, HELD_FILE)
	assert version_names(job, 0) == names
	name_limited_vault.not_utf8 = None
	reason, out, _ = an_attempt(job, capsys)
	assert reason is None and HELD_FILE not in version_names(job, 1) and version_names(job, 0) == names, out[-4000:]
	name_limited_vault.not_utf8 = errno.EINVAL
	write(os.path.join(job.monitor, 'a.txt'), 'a3')
	reason, out, _ = an_attempt(job, capsys)
	assert reason is None and len(committed_versions(job)) == 3, out[-4000:]


@pytest.mark.parametrize('case', ['file', 'folder', 'link'])
def test_unfolds_link_names_the_held_entry(job, fake_pool, name_limited_vault, monkeypatch, capsys, case):
	# FAILS: 0.55.9 names p/s ('file', 'folder': recording p/s in <V0> failed: [Errno 22] ...), or p/d\xff/x ('link'), the entry recorded.
	# 'file', 'folder': V0 holds p/caf\xe9 (a file) or p/d\xff/x (a folder) beside p/s, on a pool whose first disk is then ntfs3 under ff; p/s's
	# change unfolds p in the version before, whose forward link of the held name is refused: the line names p/caf\xe9 or p/d\xff (read from
	# the link's text, which holds the rel), not the staged path. 'link': V0 holds p/d\xff/x and p/d\xff/y; the delete of p/d\xff/x (a held
	# name's delete, which the rule does not hold back) unfolds p, then p/d\xff, where the ASCII-named link of x or y (the test takes either) is refused for its text alone,
	# which holds d\xff: the line names p/d\xff. The stand-in refuses from unfold(p/d\xff) on (the links of p's unfold landing on a disk that
	# takes the name, as pfrd can place them, VM N2), else unfold(p) would meet the held name first
	held = HELD_FILE if case == 'file' else HELD_FOLDER
	tree = {'p/s': 's', **({f'p/{held}': 'h'} if case == 'file' else {f'p/{held}/x': 'x', f'p/{held}/y': 'y'})}
	held_on_a_pool(job, fake_pool, name_limited_vault, tree)
	if case == 'link':
		name_limited_vault.not_utf8 = None
		unfolded, real_unfold = [], rv.TreeWriter.unfold
		def unfold(self, rel):
			unfolded.append(rel)
			if rel.rstrip('/') == f'p/{held}':
				name_limited_vault.not_utf8 = errno.EINVAL
			return real_unfold(self, rel)
		monkeypatch.setattr(rv.TreeWriter, 'unfold', unfold)
		os.remove(os.path.join(job.monitor, 'p', held, 'x'))
	else:
		write(os.path.join(job.monitor, 'p', 's'), 's2')
	stopped_with(job, capsys, f'p/{held}')
	refused = refused_at(name_limited_vault, 'symlink')
	assert len(refused) == 1 and refused[0].startswith(rv.STAGING_NAME + '/')
	assert os.path.basename(refused[0]) in (('x', 'y') if case == 'link' else (held,))
	if case == 'link':
		assert [rel.rstrip('/') for rel in unfolded] == ['p', f'p/{held}']


@pytest.mark.parametrize('part', ['mkdir', 'keep_entry'])
def test_hard_link_trees_mkdir_and_keep_entrys_link_name_the_held_part(job, fake_pool, name_limited_vault, capsys, part):
	# FAILS: 0.55.9 names e ('mkdir': recording e in <V0> failed: [Errno 22] ...), or p ('keep_entry').
	# 'mkdir': on a pool whose first disk is then ntfs3 under ff, V0 holding e/d\xff/x: the delete of e records it by hard_link_tree(), whose
	# mkdir of d\xff in staging is refused: the line names e/d\xff, the entry the way out acts on (the error carries it, final review's t10 B5),
	# not the staged path the refused mkdir was made at. 'keep_entry': off a pool, on a vault typed
	# ntfs3 refusing reserved names (windows, on after V0) with no RENAME_EXCHANGE (no_exchange, as ntfs3 answers, so the writer takes two
	# renames and record() keeps every entry, else it would exchange p in whole and the batch would commit) and refusing a hard link of a
	# reserved name (link_reserved, N1), V0 holding p/a:b: the delete of p records it by keep_entry()'s link of a:b, refused: the line names
	# p/a:b, read from the link's source, not its staged target
	if part == 'mkdir':
		held_on_a_pool(job, fake_pool, name_limited_vault, {f'e/{HELD_FOLDER}/x': 'x', 'a.txt': 'a'})
		def delete():
			shutil.rmtree(os.path.join(job.monitor, 'e'))
			return [('delete', 'e/')]
		attempt = an_attempt(job, capsys, delete)
		made = refused_at(name_limited_vault, 'mkdir')
		assert len(made) == 1 and made[0].startswith(rv.STAGING_NAME + '/') and os.path.basename(made[0]) == HELD_FOLDER, (attempt[0], made)
		the_line(attempt, f'e/{HELD_FOLDER}')
		assert len(committed_versions(job)) == 1
		return
	ntfs_typed(job, fake_pool, name_limited_vault, False)
	seed_monitor(job, {'p/a:b': 'r', 'a.txt': 'a'})
	shown_failure(run_backup, job)
	assert version_names(job, 0) == ['a.txt', 'p', 'p/a:b']
	name_limited_vault.windows = name_limited_vault.writes_only = name_limited_vault.link_reserved = name_limited_vault.no_exchange = True
	shutil.rmtree(os.path.join(job.monitor, 'p'))
	stopped_with(job, capsys, 'p/a:b')
	assert [os.path.basename(rel) for rel in refused_at(name_limited_vault, 'link')] == ['a:b']


def test_exchange_ins_rename_onto_a_held_name_gives_the_line(job, fake_pool, name_limited_vault, monkeypatch, capsys):
	# FAILS: 0.55.9 names the record (recording d\xff in <V0> failed: [Errno 22] ...). 0.56.1 fails at the assert on the refused renames'
	# place (all in staging): the refused rename is V0's d\xff, not one in staging (read at c2a4378, the branch before prototype R, whose
	# exchange_in() code is 0.56.1's).
	# On a pool whose first disk is then ntfs3 under ff, V0 holds the folder d\xff, empty (so its delete records the folder itself first, and not
	# an entry below it, whose record would unfold d\xff and meet the name in a link's text, as test_unfolds_link_names_the_held_entry's 'link'
	# does), beside a.txt, and the delete of d\xff records it by exchange_in(). From round 0.56.2 (spec section 10, prototype R) that first renames
	# the folder built in staging onto its own name inside staging (<staging>/<6 hex>/d\xff), refused there (rename_onto [EINVAL], spent by that
	# rename): the plain line names d\xff, the one refused rename is the one in staging, nothing of the version before moved, so it reads whole
	# and the ground truth has no line. The stand-in refuses from the hand-over's return on (its links landing on a disk that takes the name, as
	# pfrd can place them, VM N2), else the hand-over would meet the held name first. The next attempt, which rolls the tree forward, with the
	# rename refused again: the same. 0.56.1 refused the rename onto d\xff after V0's link of it had left for staging and renamed the link back
	# (it fails here at the refused rename's place, V0's d\xff), and with that undo refused too left the version before without d\xff, which the
	# put-back then could not write: on a pool a refused held name is now stopped by the rename inside staging before any link moves
	# (test_route_a_on_a_pool_keeps_the_version_before_whole), so a refused undo cannot follow it in one attempt (route B's state stays:
	# test_route_b_on_a_pool_stops_with_the_plain_held_name_line). The refusal lifted, the next attempt commits, V0 whole
	os.mkdir(os.path.join(job.monitor, HELD_FOLDER))
	names = held_on_a_pool(job, fake_pool, name_limited_vault, {'a.txt': 'a'})
	assert names == sorted(['a.txt', HELD_FOLDER])
	name_limited_vault.not_utf8 = None
	handed, real_hand_over = [], rv.hand_over
	def hand_over(*args, **kwargs):
		writer = real_hand_over(*args, **kwargs)
		handed.append(writer)
		name_limited_vault.not_utf8, name_limited_vault.rename_onto = errno.EINVAL, [errno.EINVAL]
		return writer
	monkeypatch.setattr(rv, 'hand_over', hand_over)
	os.rmdir(os.path.join(job.monitor, HELD_FOLDER))
	for attempt in (1, 2):
		stopped_with(job, capsys, HELD_FOLDER)
		assert len(handed) == 1 and name_limited_vault.rename_onto == [] and version_names(job, 0) == names
		refused = refused_at(name_limited_vault, 'rename')
		# each refused rename the one in staging onto the held name, <staging>/<6 hex>/d\xff: none of V0's
		in_staging = [rel.split('/')[0] == rv.STAGING_NAME and rel.count('/') == 2 and os.path.basename(rel) == HELD_FOLDER for rel in refused]
		assert len(refused) == attempt and all(in_staging), [rv.shown(rel) for rel in refused]
		assert view_truth.WRONG == [], [rv.shown(line) for line in view_truth.WRONG]
		name_limited_vault.rename_onto = [errno.EINVAL]
	name_limited_vault.not_utf8, name_limited_vault.rename_onto = None, None
	reason, out, _ = an_attempt(job, capsys)
	assert reason is None and len(committed_versions(job)) == 2, out[-4000:]
	assert version_names(job, 0) == names and HELD_FOLDER not in version_names(job, 1)


def a_cut_after_the_hand_over(job, monkeypatch, *events):
	'''
	A batch of events (event, rel) cut right after its hand-over, as a crash leaves it: the tree, the new version's folder, stays with no change
	list (the next scan rolls it forward), the version before a folder of forward links. (the version before's folder, the tree's.)
	'''
	versions = committed_versions(job)
	def cut(*args, **kwargs):
		raise RuntimeError('cut')
	with monkeypatch.context() as stand_in:
		stand_in.setattr(rv, 'do_reverb_backup', cut)
		with pytest.raises(RuntimeError):
			watched(job, *((event, os.path.join(job.monitor, rel)) for event, rel in events))
	tree = [os.path.join(job.job_vault, name) for name in os.listdir(job.job_vault) if rv.vault_version_number(name) == len(versions)]
	assert committed_versions(job) == versions and len(tree) == 1
	return versions[-1], tree[0]


@pytest.mark.parametrize('put_back', ['link', 'folder'])
def test_the_scans_put_backs_give_the_line(job, fake_pool, name_limited_vault, monkeypatch, capsys, put_back):
	# FAILS: 0.55.9's line is the scan's raw one (cannot make the tree <V1> ready for its roll-forward: [Errno 22] Invalid argument: ...).
	# The state exchange_in()'s cut leaves, made by hand (on 0.55.9 the hand-over fails before its renames, so no cut state arises there by
	# itself): on a pool, V0 holding d\xff/x beside a.txt, a batch of a.txt's change cut after its hand-over (the stand-in's refusal off for it).
	# 'link': V0's forward link of d\xff removed, as the cut that moved it into staging leaves V0 (nothing is put in staging here: the put-back
	# reads the link's absence), while the tree holds d\xff: the next attempt's scan puts the
	# link back (put_back_forward_links()), by a link made in staging and hard linked in: refused at the making, as its text names d\xff: the plain line names d\xff. 'folder': V0's d\xff made a real folder of forward links, as a
	# record cut half way leaves it, and the tree's d\xff gone: put_back_recorded() makes the tree's d\xff again, refused: the line names d\xff
	names = held_on_a_pool(job, fake_pool, name_limited_vault, {f'{HELD_FOLDER}/x': 'x', 'a.txt': 'a'})
	name_limited_vault.not_utf8 = None
	write(os.path.join(job.monitor, 'a.txt'), 'a2')
	previous, tree = a_cut_after_the_hand_over(job, monkeypatch, ('modify', 'a.txt'))
	kept = os.path.join(previous, HELD_FOLDER)
	assert os.readlink(kept) == rv.forward_text(HELD_FOLDER, os.path.basename(tree))
	os.unlink(kept)
	if put_back == 'folder':
		os.mkdir(kept)
		os.symlink(rv.forward_text(f'{HELD_FOLDER}/x', os.path.basename(tree)), os.path.join(kept, 'x'))
		shutil.rmtree(os.path.join(tree, HELD_FOLDER))
	name_limited_vault.not_utf8 = errno.EINVAL
	stopped_with(job, capsys, HELD_FOLDER)
	if put_back == 'link':
		made = refused_at(name_limited_vault, 'symlink')
		assert len(made) == 1 and made[0].startswith(rv.STAGING_NAME + '/') and not os.path.lexists(kept), made
	else:
		assert [os.path.relpath(rel, os.path.basename(tree)) for rel in refused_at(name_limited_vault, 'mkdir')] == [HELD_FOLDER]
	# V0 held the folder before the cut (the put-back it needs is the cut's, not a plain folder's)
	assert HELD_FOLDER in names


def test_a_held_name_past_a_fallen_limit(job, fake_pool, name_limited_vault, capsys):
	# FAILS: a raw OSError: [Errno 36] File name too long and a traceback, at the hand-over's forward link of the top-level name.
	# On a pool of two xfs disks reporting and taking names of 200 bytes, V0 holds a file of 120 bytes at the top, one below p and a folder of
	# 120 bytes below q; then the pool's limit falls to 100 (a shorter disk joined it: reported and refused past 100, writes_only; the spec's
	# draft says 50 and 60 bytes, but a disk taking 50 would refuse the vault's own change list's name, of about 70 bytes, which no storage
	# filesystem does, spec section 6's VM lead). A change of a.txt: the top-level name's forward link is refused (ENAMETOOLONG), the plain line
	# names it. Its delete with the stand-in's refusal off (the writes landing off the shorter disk, its way out) commits. With the refusal on
	# again: a change of p/s commits (# pin: unfold()'s forward link of the 120-byte file, refused by the name's length, falls back to a hard
	# link, which lands on the source's disk, the stand-in taking it; on 0.55.9 too); a change of q/s fails at unfold()'s fallback for the
	# 120-byte folder, its mkdir in staging refused: the line names q/ and the folder, the entry the way out acts on, not the staged path
	disks = pool_of_types(job, fake_pool, name_limited_vault, 'xfs', 'xfs')
	name_limited_vault.reported = name_limited_vault.refuse_over = 200
	top, file_below, folder_below = 't' * 120, 'f' * 120, 'g' * 120
	seed_monitor(job, {top: 't', 'p/s': 's', f'p/{file_below}': 'f', 'q/s': 's', f'q/{folder_below}/x': 'x', 'a.txt': 'a'})
	shown_failure(run_backup, job)
	assert top in version_names(job, 0) and disks
	name_limited_vault.reported = name_limited_vault.refuse_over = 100
	name_limited_vault.writes_only = True
	write(os.path.join(job.monitor, 'a.txt'), 'a2')
	stopped_with(job, capsys, top, 'File name too long')
	os.remove(os.path.join(job.monitor, top))
	name_limited_vault.refuse_over = 200
	reason, out, _ = an_attempt(job, capsys)
	assert reason is None and top not in version_names(job, 1), out[-4000:]
	name_limited_vault.refuse_over = 100
	write(os.path.join(job.monitor, 'p', 's'), 's2')
	reason, out, _ = an_attempt(job, capsys)
	assert reason is None and len(committed_versions(job)) == 3 and f'p/{file_below}' in version_names(job, 1), out[-4000:]
	assert [os.path.basename(rel) for rel in refused_at(name_limited_vault, 'symlink')] == [top, file_below]
	write(os.path.join(job.monitor, 'q', 's'), 's2')
	attempt = an_attempt(job, capsys)
	made = refused_at(name_limited_vault, 'mkdir')
	assert len(made) == 1 and made[0].startswith(rv.STAGING_NAME + '/') and os.path.basename(made[0]) == folder_below
	the_line(attempt, f'q/{folder_below}', 'File name too long')
	assert len(committed_versions(job)) == 3


@pytest.mark.parametrize('kind', ['file', 'folder', 'link'])
def test_a_held_reserved_name_off_a_pool_gives_the_line(job, fake_pool, name_limited_vault, capsys, kind):
	# FAILS: a raw OSError: [Errno 22] Invalid argument and a traceback, at the hand-over's forward link of a:b, before the renames.
	# Off a pool, on a vault typed ntfs3, V0 holds a:b at the top (a file, a folder holding x, or a link the version holds, a symlink whose name
	# the disk refuses) beside a.txt, backed up before windows_names (the stand-in's windows off); then on (windows, writes_only): a.txt's change
	# fails at the hand-over's forward link of a:b, with the plain line naming a:b (Q65 (iii))
	ntfs_typed(job, fake_pool, name_limited_vault, False)
	seed_monitor(job, {'a.txt': 'a', **({'a:b': 'r'} if kind == 'file' else {'a:b/x': 'x'} if kind == 'folder' else {})})
	if kind == 'link':
		os.symlink('a.txt', os.path.join(job.monitor, 'a:b'))
	shown_failure(run_backup, job)
	assert 'a:b' in version_names(job, 0)
	name_limited_vault.windows = name_limited_vault.writes_only = True
	write(os.path.join(job.monitor, 'a.txt'), 'a2')
	stopped_with(job, capsys, 'a:b')
	assert [os.path.basename(rel) for rel in refused_at(name_limited_vault, 'symlink')] == ['a:b']


def failed_with(job, monkeypatch, capsys, error):
	'''an_attempt() of a job whose batch raises error (do_backup() stood in), its vault's scan stood in to find nothing: what an_attempt() gives.'''
	raised = []
	def do_backup(*args, **kwargs):
		raised.append(error)
		raise error
	with monkeypatch.context() as stand_in:
		stand_in.setattr(rv, 'do_backup', do_backup)
		stand_in.setattr(rv, 'get_vault_info', lambda job_vault: rv.VaultInfo({}, 0, 0))
		result = an_attempt(job, capsys)
	assert raised == [error]
	return result


def a_version_name(number) -> str:
	'''A version folder's name of number, made now.'''
	return f'V{number}--{datetime.datetime.now().astimezone().strftime(rv.VAULT_TIMESTAMP_FORMAT)}'


def raised_by(call, *args):
	'''The exception call(*args) raises.'''
	try:
		call(*args)
	except BaseException as e:
		return e
	raise AssertionError(f'{call} raised nothing')


# sweep_version_folder() raises its JobFailure with no 'from e', so a chained case of it would be its context_only case again
WRAPPERS = [(wrapper, chained) for wrapper in ('record', 'pre_record', 'unfold', 'roll_forward', 'sweep') for chained in (True, False)
	if (wrapper, chained) != ('sweep', True)]


@pytest.mark.parametrize('wrapper, chained', WRAPPERS, ids=[f'{wrapper}-{"from_e" if chained else "context_only"}' for wrapper, chained in WRAPPERS])
def test_every_wrapper_reaches_the_entry_through_its_context(job, monkeypatch, capsys, wrapper, chained):
	# FAILS: 0.55.9 keeps each wrapper's raw line (recording ..., cannot make the tree ..., removing ... failed: [Errno 22] ...).
	# Each wrapper that re-words an OSError into a JobFailure (record(), pre_record(), unfold()'s exchange, the scan's roll-forward,
	# sweep_version_folder()'s removal) meets an EINVAL at <V0>/p/caf\xe9 from a stand-in of the call it wraps; its JobFailure, raised through
	# backuper()'s handler, gives the plain line naming p/caf\xe9, with 'from e' kept and with the cause dropped (context_only: as a wrapper with
	# no 'from e' raises it, so the walk reads __context__; sweep_version_folder() is such a wrapper, so it has that case alone)
	seed_monitor(job, {'p/x': 'x', 'a.txt': 'a'})
	v0 = run_backup(job)[-1]
	write(os.path.join(job.monitor, 'a.txt'), 'a2')
	v1 = backup(job, ('a.txt', 'modify'))[-1]
	at = os.path.join(v0, 'p', HELD_FILE)
	def refused(*args, **kwargs):
		raise OSError(errno.EINVAL, os.strerror(errno.EINVAL), at)
	writer = rv.TreeWriter(v1, previous=v0, job_vault=job.job_vault, pooled=False)
	with monkeypatch.context() as stand_in:
		if wrapper in ('record', 'pre_record'):
			stand_in.setattr(rv.TreeWriter, 'ensure_real', refused)
			writer.two_renames = wrapper == 'pre_record'
			failure = raised_by(writer.record, f'p/{HELD_FILE}', False) if wrapper == 'record' else raised_by(writer.pre_record, [(rv.FOLDER_OP, 'p')])
		elif wrapper == 'unfold':
			stand_in.setattr(rv.TreeWriter, 'exchange_in', refused)
			failure = raised_by(writer.unfold, 'p')
		elif wrapper == 'roll_forward':
			tree = os.path.join(job.job_vault, a_version_name(2))
			os.mkdir(tree)
			write(os.path.join(tree, 'a.txt'), 'a3')
			stand_in.setattr(rv, 'prepare_roll_forward', refused)
			failure = raised_by(rv.get_vault_info, job.job_vault)
		else:
			os.makedirs(os.path.join(v1, 'p', HELD_FILE))
			stand_in.setattr(rv.TreeWriter, 'remove_now', refused)
			manifest = rv.VaultManifest(job.job_vault)
			try:
				failure = raised_by(rv.sweep_version_folder, manifest, v1, rv.TouchedScopes([''], []), writer)
			finally:
				manifest.close()
	assert isinstance(failure, rv.JobFailure) and isinstance(failure.__context__, OSError), rv.shown(repr(failure))
	if not chained:
		failure.__cause__ = None
		failure.__suppress_context__ = False
	the_line(failed_with(job, monkeypatch, capsys, failure), f'p/{HELD_FILE}')


def test_a_move_onto_a_name_the_disk_refuses_gives_the_line_and_no_copy(job, monkeypatch, capsys):
	# FAILS (final review, t10 B3): the replay's generic handler for a move logged a traceback and went on with delete & copy, whose copy no name
	# could take; the held-name line was never given. V0 holds a.txt and b.txt; b.txt moves to caf\xe9, a batch of one move event, and the
	# version's rename (TreeWriter.rename(), stood in) is refused with an EINVAL, as an NTFS disk refuses a name written anew, naming the
	# target in filename2 as os.rename() does (the wave's re-review, t8 F1: the stand-in named it in filename, a path the batch never
	# touches, so a handler that ignored filename2 passed): the attempt fails with the plain line naming caf\xe9, no traceback, no copy tried
	# in its place, no version made
	seed_monitor(job, {'a.txt': 'a', 'b.txt': 'b'})
	shown_failure(run_backup, job)
	reached, copies = [], []
	def refused(self, source, target):
		reached.append((source, target))
		raise OSError(errno.EINVAL, os.strerror(errno.EINVAL), self.path(source), None, self.path(target))
	monkeypatch.setattr(rv.TreeWriter, 'rename', refused)
	real_copy = rv.TreeWriter.copy
	monkeypatch.setattr(rv.TreeWriter, 'copy', lambda self, *args: (copies.append(args[1]), real_copy(self, *args))[1])
	def move():
		os.rename(os.path.join(job.monitor, 'b.txt'), os.path.join(job.monitor, HELD_FILE))
		return [('move', HELD_FILE, 'b.txt')]
	attempt = an_attempt(job, capsys, move)
	assert reached == [('b.txt', HELD_FILE)]
	the_line(attempt, HELD_FILE)
	assert copies == [] and len(committed_versions(job)) == 1


def test_a_folder_the_disk_refuses_to_make_gives_the_line(job, monkeypatch, capsys):
	# FAILS (final review, t10 B4): make_real_folder() logged the refused mkdir's OSError and returned False, and make_folder()'s JobFailure
	# carried no cause, so the attempt's FAILED reason was the raw 'making the folder ... in the version failed' with no way out. The new
	# folder p/caf\xe9 is made in the version by make_folder(), its mkdir refused with an EINVAL (as an NTFS disk refuses the name): the
	# JobFailure is raised from the OSError, and backuper()'s handler gives the plain line naming p/caf\xe9, with no traceback
	seed_monitor(job, {'p/x': 'x', 'a.txt': 'a'})
	v0 = run_backup(job)[-1]
	write(os.path.join(job.monitor, 'a.txt'), 'a2')
	v1 = backup(job, ('a.txt', 'modify'))[-1]
	writer = rv.TreeWriter(v1, previous=v0, job_vault=job.job_vault, pooled=False)
	reached, real_mkdir = [], os.mkdir
	def mkdir(path, *args, **kwargs):
		if os.path.basename(os.fsdecode(path)) == HELD_FILE:
			reached.append(path)
			raise OSError(errno.EINVAL, os.strerror(errno.EINVAL), os.path.join(v0, 'p', HELD_FILE))
		return real_mkdir(path, *args, **kwargs)
	with monkeypatch.context() as stand_in:
		stand_in.setattr(os, 'mkdir', mkdir)
		stand_in.setattr(rv.TreeWriter, 'record', lambda *args: None)
		stand_in.setattr(rv.TreeWriter, 'flush_if_needed', lambda *args: None)
		failure = raised_by(writer.make_folder, f'p/{HELD_FILE}')
	assert reached and isinstance(failure, rv.JobFailure) and isinstance(failure.__cause__, OSError), rv.shown(repr(failure))
	the_line(failed_with(job, monkeypatch, capsys, failure), f'p/{HELD_FILE}')


@pytest.mark.parametrize('case', ['no filename', 'a probe folder', 'pathconf raising', 'a pool not ready', 'the monitored mount changed', 'a:b on ext4'])
def test_held_name_line_is_total(job, monkeypatch, capsys, case):
	# FAILS: for 'a:b on ext4' alone (0.55.9 keeps the raw line, OSError: [Errno 22] Invalid argument: '<V1>/d/a:b'); the other cases pin: they
	# pass on 0.55.9, and fail on a build whose rule can raise, as backuper()'s handler would then raise in place of failing the job. Each error raised by a batch
	# (do_backup() stood in), through backuper()'s handlers: an OSError with no filename; a JobFailure of VaultNames.probe() from its mkdir's
	# EINVAL on a bytes, relative filename (.name-probe-...); an ENAMETOOLONG of a 300-byte name while os.pathconf() of the job vault raises; a
	# PoolNotReady from an ENOENT on a held name's path; a MonitoredMountChanged from an EIO: each keeps its raw line, the exception's type and
	# the handler's flow (the mount changed still notes the lost root, the pool's problem off a pool none). An EINVAL whose path holds a:b on a
	# vault the handler does not know the type of (the test sets none: the host's filesystem, where only a program error gives EINVAL) gets the
	# line, its strerror kept
	os.makedirs(job.job_vault, exist_ok=True)
	version = os.path.join(job.job_vault, a_version_name(1))
	asked = []
	if case == 'no filename':
		error = OSError(errno.EINVAL, os.strerror(errno.EINVAL))
	elif case == 'a probe folder':
		real_mkdir = os.mkdir
		def mkdir(path, *args, **kwargs):
			if kwargs.get('dir_fd') is not None:
				asked.append(path)
				raise OSError(errno.EINVAL, os.strerror(errno.EINVAL), path)
			return real_mkdir(path, *args, **kwargs)
		with monkeypatch.context() as stand_in:
			stand_in.setattr(os, 'mkdir', mkdir)
			error = raised_by(rv.VaultNames(job.job_vault, False).probe, os.fsencode(HELD_FILE))
		assert isinstance(error, rv.JobFailure) and isinstance(asked[0], bytes) and asked[0].startswith(b'.name-probe-')
	elif case == 'pathconf raising':
		error = OSError(errno.ENAMETOOLONG, os.strerror(errno.ENAMETOOLONG), os.path.join(version, 'n' * 300))
		real_pathconf = os.pathconf
		def pathconf(path, name):
			if os.path.abspath(path) == os.path.abspath(job.job_vault):
				asked.append(path)
				raise OSError(errno.EIO, os.strerror(errno.EIO), path)
			return real_pathconf(path, name)
		monkeypatch.setattr(os, 'pathconf', pathconf)
	elif case == 'a pool not ready':
		try:
			try:
				raise OSError(errno.ENOENT, os.strerror(errno.ENOENT), os.path.join(version, HELD_FILE))
			except OSError as e:
				raise rv.PoolNotReady('disk /mnt/disk1 of the pool /mnt/pool is not mounted') from e
		except rv.PoolNotReady as e:
			error = e
	elif case == 'the monitored mount changed':
		try:
			try:
				raise OSError(errno.EIO, os.strerror(errno.EIO), os.path.join(version, HELD_FILE))
			except OSError as e:
				raise rv.MonitoredMountChanged(f'the monitored filesystem changed under {job.monitor}') from e
		except rv.MonitoredMountChanged as e:
			error = e
	else:
		error = OSError(errno.EINVAL, os.strerror(errno.EINVAL), os.path.join(version, 'd', 'a:b'))
	attempt = failed_with(job, monkeypatch, capsys, error)
	if case == 'a:b on ext4':
		the_line(attempt, 'd/a:b')
		return
	reason, out, control = attempt
	raw = error.reason if isinstance(error, rv.JobFailure) else f'{type(error).__name__}: {error}'
	assert reason == rv.shown(raw) and ('Traceback' in out) != isinstance(error, rv.JobFailure)
	assert control.lost_roots() == (1 if case == 'the monitored mount changed' else 0)
	if case == 'pathconf raising' and hasattr(rv, 'held_name_line'):
		assert asked


@pytest.mark.parametrize('case', ['EINVAL, nothing refused', 'EILSEQ, nothing refused', 'a name the rules accept that the disk refuses',
	'a path too long as a whole', 'a long name in a path too long as a whole', 'an error raised while a long name\'s handler ran',
	'ENOSPC on a held name', 'EIO on a held name', 'a copy cp refuses', 'off a pool, a name the vault takes'])
def test_other_failures_keep_their_raw_line(job, fake_pool, name_limited_vault, monkeypatch, capsys, case):
	# pin: passes on 0.55.9, which has no rule, and fails on a build whose rule gives its line for an error that says nothing of a refused name.
	# Through backuper()'s handlers, each keeps its raw line (an OSError's traceback, a JobFailure's reason): an EINVAL or an EILSEQ whose path
	# holds no part a rule refuses; a name the rules accept that the disk refuses (a held top-level name of 60 bytes on a pool reporting 100
	# whose disk takes 50, the stand-in's writes_only: the hand-over's link answers ENAMETOOLONG for a name within the limit the vault
	# reports, so it is no name the line can name); an ENAMETOOLONG of a path too long as a whole, every part short; an EIO
	# whose path holds a held name; a copy cp refuses (link_or_copy()'s copy where the link answers EXDEV: its JobFailure's context is an EXDEV).
	# An ENOSPC there gets the full disk's one line, whatever its path holds, and no traceback (round 0.56.7)
	# FAILS (final review, t10 B1 and B2: each gets the held-name line of a name that is not the cause): an ENAMETOOLONG of a path past 4,095
	# bytes whose last name is 300 bytes ('a long name in a path too long as a whole': the path's error, whatever its names); an EIO raised
	# by a handler that ran for an ENAMETOOLONG of a 300-byte name (unfold()'s keep_entry() failing as it handles the long name): the EIO's own
	# line, not 'File name too long' for the name its handler was handling.
	# And off a pool, a name the vault takes (whose bytes are not UTF-8, and a:b) is backed up beside a change, nothing failing
	version = os.path.join(job.job_vault, a_version_name(1))
	if case == 'a name the rules accept that the disk refuses':
		pool_of_types(job, fake_pool, name_limited_vault, 'xfs', 'xfs')
		seed_monitor(job, {'t' * 60: 't', 'a.txt': 'a'})
		shown_failure(run_backup, job)
		name_limited_vault.refuse_over, name_limited_vault.writes_only = 50, True
		write(os.path.join(job.monitor, 'a.txt'), 'a2')
		reason, out, _ = an_attempt(job, capsys)
		assert reason.startswith('OSError: [Errno 36] File name too long: ') and 'Traceback' in out, reason
		assert [os.path.basename(rel) for rel in refused_at(name_limited_vault, 'symlink')] == ['t' * 60]
		return
	if case == 'off a pool, a name the vault takes':
		seed_monitor(job, {HELD_FILE: 'h', 'a:b': 'r', 'a.txt': 'a'})
		shown_failure(run_backup, job)
		write(os.path.join(job.monitor, 'a.txt'), 'a2')
		reason, out, _ = an_attempt(job, capsys)
		assert reason is None and 'Job failed' not in out and version_names(job, 1) == sorted(['a.txt', 'a:b', HELD_FILE]), out[-4000:]
		return
	if case == 'an error raised while a long name\'s handler ran':
		# the vault must exist, or the limit cannot be read and nothing is named whatever the walk does
		os.makedirs(job.job_vault, exist_ok=True)
		try:
			try:
				raise OSError(errno.ENAMETOOLONG, os.strerror(errno.ENAMETOOLONG), os.path.join(version, 'p', 'n' * 300))
			except OSError:
				raise OSError(errno.EIO, os.strerror(errno.EIO), os.path.join(version, 'p', 'other'))
		except OSError as e:
			error = e
	elif case == 'a copy cp refuses':
		source, target = os.path.join(version, HELD_FILE), os.path.join(rv.staging_path(job.job_vault), 'abcdef')
		linked, copied = [], []
		def link(src, dst, *args, **kwargs):
			linked.append(src)
			raise OSError(errno.EXDEV, os.strerror(errno.EXDEV), src, None, dst)
		def run_command(command, *args, **kwargs):
			copied.append(command)
			return SimpleNamespace(returncode=1, stderr=[])
		with monkeypatch.context() as stand_in:
			stand_in.setattr(os, 'link', link)
			stand_in.setattr(rv.multiCMD, 'run_command', run_command)
			error = raised_by(rv.link_or_copy, source, target)
		assert linked and copied and isinstance(error, rv.JobFailure), rv.shown(repr(error))
	else:
		code, path = {
			'EINVAL, nothing refused': (errno.EINVAL, os.path.join(version, 'd', 'plain')),
			'EILSEQ, nothing refused': (errno.EILSEQ, os.path.join(version, 'd', 'plain')),
			'a path too long as a whole': (errno.ENAMETOOLONG, os.path.join(version, *['d' * 40] * 110)),
			'a long name in a path too long as a whole': (errno.ENAMETOOLONG, os.path.join(version, *['d' * 40] * 100, 'n' * 300)),
			'ENOSPC on a held name': (errno.ENOSPC, os.path.join(version, HELD_FILE)),
			'EIO on a held name': (errno.EIO, os.path.join(version, HELD_FILE)),
		}[case]
		if case == 'a long name in a path too long as a whole':
			os.makedirs(job.job_vault, exist_ok=True)
		error = OSError(code, os.strerror(code), path)
	reason, out, _ = failed_with(job, monkeypatch, capsys, error)
	if case == 'ENOSPC on a held name':
		assert reason == rv.shown(f'no room is left on a disk, or a quota is used up ({error}); free some room, or leave folders out (Skip List File); a restart of reverberator tries again at once') and 'Traceback' not in out
		return
	raw = error.reason if isinstance(error, rv.JobFailure) else f'{type(error).__name__}: {error}'
	assert reason == rv.shown(raw) and ('Traceback' in out) != isinstance(error, rv.JobFailure)


# ---- round 0.56 (spec section 5): the check counts its fixes after the replay, as rows applied, and logs "Fixed N differences" then, in place of
# "Fixing N differences" before it: an entry a rule leaves out in a touched place, which the comparison finds each time (it asks neither rule),
# is no fix


def backuper_lines(monkeypatch) -> list:
	'''The backuper's lines from now on, as given to backuperTeeLogToTl(), in order; each is logged as before too.'''
	lines = []
	real = rv.backuperTeeLogToTl
	def spy(path, message, **kwargs):
		lines.append(message)
		return real(path, message, **kwargs)
	monkeypatch.setattr(rv, 'backuperTeeLogToTl', spy)
	return lines


@pytest.mark.parametrize('shape', ['a new name that is not UTF-8 on a pool with ntfs3', 'a held name modified', 'a new 101-byte name off a pool'])
def test_a_left_out_name_in_a_touched_place_logs_no_fixing_line(job, fake_pool, name_limited_vault, monkeypatch, capsys, shape):
	# FAILS (probed): a new not-UTF-8 name on a pool with ntfs3, a held one modified with a sibling, a new 101-byte name off a
	# pool, each with a sibling's change: no 'Fixing' and no 'Fixed' line
	# 0.55.9 logs "Fixing 1 differences" before the check's replay, which leaves the entry out again. The held name: p/caf\xe9 backed up while
	# both disks of the pool were xfs, the first then ntfs3 (held_on_a_pool()), below the top, as a held top-level name stops the hand-over
	# (spec section 4). Each batch commits the sibling, a.txt, the entry left out with its one line (the stand-in reached), the version keeping
	# what it held of it
	sibling = os.path.join(job.monitor, 'a.txt')
	if shape == 'a new name that is not UTF-8 on a pool with ntfs3':
		disks = pool_of_types(job, fake_pool, name_limited_vault, 'xfs', 'ntfs3')
		seed_monitor(job, {'a.txt': 'a'})
		shown_failure(run_backup, job)
		entry, event, cause = os.path.join(job.monitor, SHORT_NOT_UTF8), 'create', unstored_on_disk_line('ntfs3', disks[1])
	elif shape == 'a held name modified':
		assert held_on_a_pool(job, fake_pool, name_limited_vault, {'a.txt': 'a', f'p/{HELD_FILE}': 'h'}) == ['a.txt', 'p', f'p/{HELD_FILE}']
		entry, event, cause = os.path.join(job.monitor, 'p', HELD_FILE), 'modify', unstored_on_disk_line('ntfs3', name_limited_vault.disks[0])
	else:
		seed_monitor(job, {'a.txt': 'a'})
		run_backup(job)
		entry, event, cause = os.path.join(job.monitor, 'f' * 101), 'create', LIMIT_LINE
	write(entry, 'new')
	write(sibling, 'a2')
	lines = backuper_lines(monkeypatch)
	capsys.readouterr()
	versions = shown_failure(watched, job, (event, entry), ('modify', sibling))
	out = capsys.readouterr()
	text = out.out + out.err
	assert 'Traceback' not in text
	assert {path: [rest.partition('; ')[0] for rest in rests] for path, rests in not_backed_up_in(text).items()} == {rv.shown(entry): [cause]}
	assert len(versions) == 2 and read(os.path.join(versions[-1], 'a.txt')) == 'a2'
	if shape == 'a held name modified':
		assert read(os.path.join(versions[-1], 'p', HELD_FILE)) == 'h'
	else:
		assert version_names(job, 1) == ['a.txt']
	assert [line for line in lines if line.startswith(('Fixing ', 'Fixed '))] == []
	# the silence is the count's: the batch's replay and the check's both met the entry (a 'Processing' line each), so no fix was found to count
	assert len([line for line in lines if line.startswith('Processing ') and rv.shown(entry) in rv.shown(line)]) == 2, lines


# ---- round 0.56, spec section 6 [Q67 (b), the user's answer of 2026-12-09, "Known limitation"]: not built, as the user answered Q66 (d) and
# Q67 (b). A held name moved to another name the rules refuse stops like any held name where a disk refuses the hand-over's write of it (spec
# section 4), and the one backup of its way out records the move as 0.55.9 does, the delete of the old name and the new one left out, so the
# newest version holds neither (docs/limitations.md, "A held name moved to a name the rules refuse is in the newest version under neither
# name"). "held" is not "tracked": refused(rel, held) passes a name the version holds that a rule now refuses, never one the rules accept, so a
# tracked name the rules accept, moved to a refused one, is a delete and a copy left out, as any accepted name moved so (Q60 (a))

# a second name whose bytes are not UTF-8, for a file and for a folder: the rules refuse it on a pool with an NTFS disk, as they refuse the first
OTHER_FILE, OTHER_FOLDER = os.fsdecode(b'th\xe9'), os.fsdecode(b'e\xff')


def test_a_held_name_moved_to_another_refused_name_stops_and_the_way_out_leaves_neither(job, fake_pool, name_limited_vault, capsys, monkeypatch):
	# pin: the stop and the way out as section 4 built them, the move adding nothing of its own; 0.55.9 stops alike, with a raw OSError: [Errno
	# 22] at the hand-over's forward link of caf\xe9 in place of the line (run on 68ffb80's reverberator.py). V0 holds caf\xe9 at the top beside
	# a.txt, on a pool whose first disk is then ntfs3 under ff (held_on_a_pool(): writes_only, the stand-in refusing what makes a name that is
	# not UTF-8). Its move to th\xe9, another name the rules refuse, comes as the attempt's second batch, a move event: the hand-over's forward
	# link of caf\xe9 is refused, the plain line naming caf\xe9, no version, the version before whole. The way out's one backup, its change of
	# the pool's order modelled by the stand-in refusing nothing (writes_only off, not_utf8 unset; the daemon's own rule still reads the ntfs3 disk in the
	# pool, so it leaves th\xe9 out): the next attempt's comparison records caf\xe9's delete and leaves th\xe9 out, with its line; the newest
	# version holds neither name, the version before caf\xe9, and no 'Fixing' or 'Fixed' line is logged beside its NOT BACKED UP line (the fourth
	# shape of spec section 5). The order back: a.txt's change commits
	names = held_on_a_pool(job, fake_pool, name_limited_vault, {'a.txt': 'a', HELD_FILE: 'h'})
	assert names == sorted(['a.txt', HELD_FILE])
	def move():
		os.rename(os.path.join(job.monitor, HELD_FILE), os.path.join(job.monitor, OTHER_FILE))
		return [('move', OTHER_FILE, HELD_FILE)]
	# the stop logs no NOT BACKED UP line of its own (th\xe9 is left out only by the way out's attempt, below)
	assert not_backed_up_in(stopped_with(job, capsys, HELD_FILE, change=move)) == {}
	assert version_names(job, 0) == names
	assert [os.path.basename(rel) for rel in refused_at(name_limited_vault, 'symlink')] == [HELD_FILE]
	name_limited_vault.writes_only, name_limited_vault.not_utf8 = False, None
	lines = backuper_lines(monkeypatch)
	reason, out, _ = an_attempt(job, capsys)
	assert reason is None and version_names(job, 1) == ['a.txt'] and version_names(job, 0) == names, out[-4000:]
	assert {path: [rest.partition('; ')[0] for rest in rests] for path, rests in not_backed_up_in(out).items()} == {
		rv.shown(os.path.join(job.monitor, OTHER_FILE)): [unstored_on_disk_line('ntfs3', name_limited_vault.disks[0])]}
	# the fourth shape of spec section 5: a held name moved to a refused one logs no 'Fixing' or 'Fixed' line beside its NOT BACKED UP line
	assert lines, 'the spy on the backuper\'s lines was never reached'
	assert [line for line in lines if line.startswith(('Fixing ', 'Fixed '))] == []
	assert history_of(job, os.path.join(job.monitor, HELD_FILE))[0] == (1, 'delete') and not tracked(job, OTHER_FILE)
	name_limited_vault.writes_only, name_limited_vault.not_utf8 = True, errno.EINVAL
	write(os.path.join(job.monitor, 'a.txt'), 'a2')
	reason, out, _ = an_attempt(job, capsys)
	assert reason is None and len(committed_versions(job)) == 3 and version_names(job, 2) == ['a.txt'], out[-4000:]


def test_a_held_folder_renamed_to_another_refused_name(job, fake_pool, name_limited_vault, capsys):
	# pin: as on 0.55.9 (run on 68ffb80's reverberator.py). Each run cited for what it ran: VM N4's baseline (2026-12-09, on 0.55.9) ran a
	# held file whose name is not UTF-8 and a 200-byte name, each moved to another refused name (docs/limitations.md), no folder; the held
	# folder's move ran in the container by this pin, and in the test VM on the branch (round 0.56's Task 24). V0 holds the folder d\xff with x beside a.txt, on a
	# pool whose first disk is then ntfs3 (held_on_a_pool()), with nothing refusing a write (the daemon's own name rule alone, as the way out's
	# change of the pool's order is modelled here): its move to e\xff, another name the rules refuse, is the delete of d\xff and e\xff left out whole, with one line: the
	# newest version holds neither name, the version before d\xff with x
	names = held_on_a_pool(job, fake_pool, name_limited_vault, {'a.txt': 'a', f'{HELD_FOLDER}/x': 'x'})
	name_limited_vault.writes_only, name_limited_vault.not_utf8 = False, None
	old, new = (os.path.join(job.monitor, name) for name in (HELD_FOLDER, OTHER_FOLDER))
	os.rename(old, new)
	capsys.readouterr()
	versions = shown_failure(watched, job, ('move', new + '/', old + '/'))
	assert len(versions) == 2 and version_names(job, 1) == ['a.txt']
	assert version_names(job, 0) == names == sorted(['a.txt', HELD_FOLDER, f'{HELD_FOLDER}/x'])
	assert name_lines(capsys, name_limited_vault) == lines_of(new, cause=unstored_on_disk_line('ntfs3', name_limited_vault.disks[0]))
	assert not tracked(job, f'{HELD_FOLDER}/') and not tracked(job, f'{OTHER_FOLDER}/')


@pytest.mark.parametrize('refused', ['not UTF-8 on a pool', 'past the pool limit', 'reserved off a pool'])
def test_an_accepted_file_renamed_to_a_refused_name_is_left_out(job, fake_pool, name_limited_vault, capsys, refused):
	# pin: as on 0.55.9 (Q60 (a)) for the rules it had (run on 68ffb80's reverberator.py), and as round 0.56's class rule (spec section 3) has it
	# off a pool, where 0.55.9 asks nothing and fails with a raw OSError: [Errno 22] at a:b's copy into the version. s, backed up, renamed to a
	# name a rule refuses: th\xe9 on a pool of an xfs disk and an ntfs3 one; a name of 101 bytes on a pool reporting 100; a:b off a pool, on a
	# vault typed ntfs3 refusing the reserved names (one probe of the class). The new version holds neither name, the version before s, one line
	# for the new name, no write refused
	if refused == 'reserved off a pool':
		ntfs_typed(job, fake_pool, name_limited_vault, True)
		name, cause = 'a:b', cannot_store_line(errno.EINVAL)
	else:
		disks = pool_of_types(job, fake_pool, name_limited_vault, 'xfs', 'ntfs3')
		name, cause = (OTHER_FILE, unstored_on_disk_line('ntfs3', disks[1])) if refused == 'not UTF-8 on a pool' else ('n' * 101, LIMIT_LINE)
	seed_monitor(job, {'a.txt': 'a', 's': 's'})
	shown_failure(run_backup, job)
	old, new = os.path.join(job.monitor, 's'), os.path.join(job.monitor, name)
	os.rename(old, new)
	capsys.readouterr()
	versions = shown_failure(watched, job, ('move', new, old))
	assert len(versions) == 2 and version_names(job, 1) == ['a.txt'] and version_names(job, 0) == ['a.txt', 's']
	assert name_lines(capsys, name_limited_vault) == lines_of(new, cause=cause)
	assert not tracked(job, 's') and not tracked(job, name)
	if refused == 'reserved off a pool':
		# the class's probe was asked (the stand-in reached): by the daemon's rule alone is the name left out
		assert probes(name_limited_vault) == ['a:b']


@pytest.mark.parametrize('disk', ['xfs', 'ntfs3'])
def test_a_tracked_accepted_file_moved_to_a_refused_name_is_left_out_whichever_disk_holds_it(job, fake_pool, name_limited_vault, capsys, disk):
	# pin: as on 0.55.9 (run on 68ffb80's reverberator.py); meant to fail on a build whose move rule takes the manifest's tracks() alone for
	# "held" and so treats the same move differently by the pool's disks (spec section 6; reasoned, no such build was run). On a pool under ff of an xfs disk and an
	# ntfs3 one, the disk given first, which takes V0's writes, s among them (the fake disks are typed folders beside the vault's own, so "which
	# disk holds s" is the order alone): s moved into q as th\xe9, a name the ntfs3 disk cannot store: the new version holds q and not s, the
	# version before both, one line for q/th\xe9, no write refused
	types = ('xfs', 'ntfs3') if disk == 'xfs' else ('ntfs3', 'xfs')
	disks = pool_of_types(job, fake_pool, name_limited_vault, *types)
	fake_pool.set_option(job.vault, 'category.create', 'ff')
	seed_monitor(job, {'a.txt': 'a', 's': 's', 'q/x': 'x'})
	shown_failure(run_backup, job)
	old, new = os.path.join(job.monitor, 's'), os.path.join(job.monitor, 'q', OTHER_FILE)
	os.rename(old, new)
	capsys.readouterr()
	versions = shown_failure(watched, job, ('move', new, old))
	assert len(versions) == 2 and version_names(job, 1) == ['a.txt', 'q', 'q/x'] and version_names(job, 0) == ['a.txt', 'q', 'q/x', 's']
	assert name_lines(capsys, name_limited_vault) == lines_of(new, cause=unstored_on_disk_line('ntfs3', disks[types.index('ntfs3')]))
	assert not tracked(job, 's') and not tracked(job, f'q/{OTHER_FILE}')


def test_off_a_pool_a_held_reserved_names_move_is_as_built(job, fake_pool, name_limited_vault, capsys):
	# pin: as round 0.56's class rule (spec section 3) and section 4 built it (0.55.9 asks nothing of a reserved name, and fails the move's batch
	# with recording p/c:d in <V0> failed: [Errno 22], run on 68ffb80's reverberator.py). Off a pool, on a vault typed ntfs3, V0 holds p/a:b
	# beside p/s and a.txt, backed up before windows_names (the stand-in's windows off); then on (the stand-in's windows answering the probe's
	# create with EINVAL, so the daemon's own rule leaves the names out: one probe of the class) and nothing written: p/a:b moved to p/c:d,
	# another reserved name, is not recorded, as off a pool the rule judges a delete's name like any other: no version, the newest keeping
	# p/a:b, one line for each name. The way out with a rename to another reserved name: the
	# vault without the option (windows off) for one backup, whose comparison records a:b's delete and copies c:d in, so the newest version holds
	# p/c:d; with the option again (windows and writes_only on), p/s's change stops with the plain line naming p/c:d, a held name again (Q67 (b):
	# "the renamed name would stop the next backup anyway")
	ntfs_typed(job, fake_pool, name_limited_vault, False)
	seed_monitor(job, {'a.txt': 'a', 'p/a:b': 'r', 'p/s': 's'})
	shown_failure(run_backup, job)
	assert version_names(job, 0) == ['a.txt', 'p', 'p/a:b', 'p/s']
	probes(name_limited_vault)
	name_limited_vault.windows = True
	old, new = os.path.join(job.monitor, 'p', 'a:b'), os.path.join(job.monitor, 'p', 'c:d')
	os.rename(old, new)
	capsys.readouterr()
	versions = shown_failure(watched, job, ('move', new, old))
	assert len(versions) == 1 and version_names(job, 0) == ['a.txt', 'p', 'p/a:b', 'p/s'] and tracked(job, 'p/a:b')
	assert name_lines(capsys, name_limited_vault) == lines_of(old, new, cause=cannot_store_line(errno.EINVAL))
	assert probes(name_limited_vault) == ['a:b']
	name_limited_vault.windows = False
	reason, out, _ = an_attempt(job, capsys)
	assert reason is None and version_names(job, 1) == ['a.txt', 'p', 'p/c:d', 'p/s'] and version_names(job, 0) == ['a.txt', 'p', 'p/a:b', 'p/s'], out[-4000:]
	name_limited_vault.windows = name_limited_vault.writes_only = True
	write(os.path.join(job.monitor, 'p', 's'), 's2')
	stopped_with(job, capsys, 'p/c:d')
	assert [os.path.basename(rel) for rel in refused_at(name_limited_vault, 'symlink')] == ['c:d']


# ---- round 0.56.1, spec section 2 [Q96 (a), chief's decision of 2026-12-15; Q97 (a), the user's answer of 2026-12-15]: a monitored time is
# compared with a vault time at the vault's time unit, by the filesystem type the batch's mount table names (100 ns on ntfs3 and fuseblk), so a
# vault on NTFS makes no version at a full comparison that finds nothing. The vault's folder is typed in a fake mount table (FakePool.add_mount(),
# or a fake pool's disks, FakePool.add()); cut_to_100_ns() stands in for NTFS's cut of a copy's times (L1, the test VM on both drivers: the
# monitored ...917, the copy's ...900)

# the mtime of each monitored entry below the root here, as L1's files had one (ns; the VM's pair ended ...917 and ...900, offset 17, and this test's own ...789 is offset 89 of the 100-ns unit ...123456700 to ...123456799),
# so the cut moves a copy's time and the copy never holds the monitored one
L1_MTIME_NS = 1_765_000_000_123_456_789


def cut_to_100_ns(monkeypatch, root) -> list:
	'''
	A stand-in for rv.record_dirty_entries(), the read of a version's rows from its entries: first every entry under root (the job vault, or the
	folder its link leads to) has its access and modification times cut to a multiple of 100 ns by floor, as NTFS keeps them, then the real one
	reads them. The version paths it was called on, so a test asserts it was reached.
	'''
	real, calls = rv.record_dirty_entries, []
	def record_dirty_entries(manifest, version_path):
		calls.append(version_path)
		for folder, folders, files in os.walk(root):
			for path in [folder] + [os.path.join(folder, name) for name in folders + files]:
				st = os.lstat(path)
				os.utime(path, ns=(st.st_atime_ns // 100 * 100, st.st_mtime_ns // 100 * 100), follow_symlinks=False)
		return real(manifest, version_path)
	monkeypatch.setattr(rv, 'record_dirty_entries', record_dirty_entries)
	return calls


def at(job, rel) -> str:
	return os.path.join(job.monitor, rel)


def l1_tree(job, tree=None, mtime_ns=L1_MTIME_NS, big=False) -> None:
	'''
	The monitored tree (by default L1's shape: a, b and d/c), with big, a file past the tail the comparison hashes (rv.HASH_SIZE), when asked,
	each monitored entry below the root, d too, given mtime_ns once the tree is written.
	'''
	seed_monitor(job, {'a': 'a', 'b': 'b', 'd/c': 'c'} if tree is None else tree)
	if big:
		with open(at(job, 'big'), 'wb') as f:
			f.write(b'x' * (rv.HASH_SIZE + 4096))
	for folder, folders, files in os.walk(job.monitor):
		for path in ([] if folder == job.monitor else [folder]) + [os.path.join(folder, name) for name in files]:
			os.utime(path, ns=(mtime_ns, mtime_ns))


def l1_first_version(job, tree=None, mtime_ns=L1_MTIME_NS, big=False) -> list:
	'''V0 of l1_tree()'s tree; the committed versions.'''
	l1_tree(job, tree, mtime_ns, big)
	versions = run_backup(job)
	assert len(versions) == 1
	return versions


def rewrite_head(path, mtime_ns) -> None:
	'''big's first bytes rewritten with no event, its size and last rv.HASH_SIZE bytes kept, its mtime set to mtime_ns: a change only its time tells.'''
	size = os.lstat(path).st_size
	with open(path, 'r+b') as f:
		f.write(b'NEW!')
	os.utime(path, ns=(mtime_ns, mtime_ns))
	assert os.lstat(path).st_size == size


def head_of(path) -> bytes:
	with open(path, 'rb') as f:
		return f.read(4)


def changes(version) -> list:
	'''(event, monitored path) of each row of the version's change list.'''
	return [(row.event, row.path) for row in rv.iter_change_list(change_list_of(version))]


def writes_to_the_version(monkeypatch) -> list:
	'''(what, rel) of each TreeWriter.copy() ('copy') and TreeWriter.file_meta() ('sync') call from now on: what the replay copied or synced.'''
	calls = []
	for name, what in (('copy', 'copy'), ('file_meta', 'sync')):
		def spy(self, source, rel, *args, _real=getattr(rv.TreeWriter, name), _what=what, **kwargs):
			calls.append((_what, rel))
			return _real(self, source, rel, *args, **kwargs)
		monkeypatch.setattr(rv.TreeWriter, name, spy)
	return calls


def test_an_ntfs_vault_makes_no_version_at_a_full_comparison(job, fake_pool, root_records, monkeypatch):
	# FAILS: 0.56 makes a version at each of three full comparisons (L1): its comparison takes each copy's cut time for a change, a, b and d/c
	# modified, d an attrib.
	# On a vault typed ntfs3, V0 of a, b and d/c, each (and d) with an mtime ending ...123456789, its copies cut to 100 ns (...123456700, the
	# premise): three full comparisons make no version
	fake_pool.add_mount(job.vault, 'ntfs3')
	cut = cut_to_100_ns(monkeypatch, job.job_vault)
	versions = l1_first_version(job)
	assert cut and os.lstat(os.path.join(versions[0], 'd', 'c')).st_mtime_ns == L1_MTIME_NS // 100 * 100
	for _ in range(3):
		assert run_backup(job) == versions


@pytest.mark.parametrize('typed', ['fuseblk', 'cifs', 'smb3', 'xfs'])
def test_the_type_alone_sets_the_unit(job, fake_pool, root_records, monkeypatch, typed):
	# FAILS: [fuseblk] 0.56 makes a version at each full comparison, as on ntfs3 (ntfs-3g on a block device shows as fuseblk); here none.
	# [cifs] 0.56.1 at fc3b9d6, the head Task 20's review read, does the same (by the code, not run: no CIFS full comparison ran, only the time
	# read back), with b'cifs' not in TIME_UNITS: a CIFS share keeps 100 ns too (one
	# Samba share in the test VM, 2026-12-17: a time ...789 read back as ...700, mountinfo type cifs), which the stand-in's cut is, as for NTFS; here none.
	# [smb3] 0.56.4 makes one at each too: the same driver under its second name
	# pin: [xfs] a version at each full comparison on both: an xfs vault keeps ns, so its times compare exactly, and the stand-in's cut copies
	# differ (with no cut, none: no other test of this module's full comparisons makes one).
	# The copies cut as on test 1, on a vault typed fuseblk, cifs, smb3 or xfs: the type in the batch's mount table alone sets the unit
	fake_pool.add_mount(job.vault, typed)
	cut = cut_to_100_ns(monkeypatch, job.job_vault)
	versions = l1_first_version(job)
	assert cut
	for _ in range(2):
		now = run_backup(job)
		if typed == 'xfs':
			modified = sorted(path for event, path in changes(now[-1]) if event == 'modify')
			assert len(now) == len(versions) + 1 and modified == [at(job, rel) for rel in ('a', 'b', 'd/c')]
			versions = now
		else:
			assert now == versions


def test_a_50_ns_rewrite_on_an_xfs_vault_is_found(job, fake_pool, root_records):
	# pin: passes on 0.56 too. On a vault typed xfs, with no cut: big rewritten with no event in its first bytes, its size and last 64 KiB kept,
	# its mtime moved 50 ns back (...739, inside the 100-ns unit of ...789, the move test 4 does not find on ntfs3): the full comparison finds it,
	# and the version holds the new bytes, its one change
	fake_pool.add_mount(job.vault, 'xfs')
	l1_first_version(job, big=True)
	rewrite_head(at(job, 'big'), L1_MTIME_NS - 50)
	versions = run_backup(job)
	assert len(versions) == 2 and head_of(os.path.join(versions[-1], 'big')) == b'NEW!' and changes(versions[-1]) == [('modify', at(job, 'big'))]


def test_a_change_inside_one_unit_on_ntfs_is_not_found_and_one_into_the_next_is(job, fake_pool, root_records, monkeypatch):
	# FAILS: 0.56 makes a version at the first full comparison, every file a modify (the cut times, L1), where the change inside one unit makes
	# none here.
	# Q96 (a)'s limit, chief's decision of 2026-12-15, pinned: on a vault typed ntfs3, its copies cut, big rewritten with no event in its first
	# bytes, its size and last 64 KiB kept, its mtime moved 50 ns back from ...789 (offset 89 of its unit, ...700 to ...799) to ...739, inside
	# the unit: the full comparison finds nothing. Moved to ...800, 11 ns after ...789, into the next unit (+50 would cross too): found, the
	# version holding big's new bytes, its one change
	fake_pool.add_mount(job.vault, 'ntfs3')
	cut = cut_to_100_ns(monkeypatch, job.job_vault)
	versions = l1_first_version(job, big=True)
	assert cut
	rewrite_head(at(job, 'big'), L1_MTIME_NS - 50)
	assert run_backup(job) == versions
	os.utime(at(job, 'big'), ns=(L1_MTIME_NS + 11, L1_MTIME_NS + 11))
	versions = run_backup(job)
	assert len(versions) == 2 and head_of(os.path.join(versions[-1], 'big')) == b'NEW!' and changes(versions[-1]) == [('modify', at(job, 'big'))]


def test_only_sync_attributes_on_ntfs_keeps_the_inode_at_a_chmod(job, fake_pool, root_records, monkeypatch):
	# FAILS: 0.56 copies a, a new inode: the attrib branch's record_vouches() and same_contents() compare the monitored mtime with the copy's
	# cut one exactly, so neither vouches.
	# With Only Sync Attributes (run_backup()'s default), on a vault typed ntfs3, its copies cut: a chmod of a, its attrib event alone, makes
	# V1, whose a is V0's a by inode, at the new mode, synced and not copied
	fake_pool.add_mount(job.vault, 'ntfs3')
	cut = cut_to_100_ns(monkeypatch, job.job_vault)
	l1_first_version(job)
	assert cut
	mode = a_mode_other_than(at(job, 'a'))
	os.chmod(at(job, 'a'), mode)
	writes = writes_to_the_version(monkeypatch)
	versions = watched(job, ('attrib', at(job, 'a')))
	assert len(versions) == 2 and reads_the_file_before(versions[-1], 'a') and writes == [('sync', 'a')]
	assert stat.S_IMODE(os.lstat(os.path.join(versions[-1], 'a')).st_mode) == mode


@pytest.mark.parametrize('osa', [True, False], ids=['osa', 'no_osa'])
@pytest.mark.parametrize('seen', ['delete_and_create', 'move'])
def test_a_move_that_keeps_its_name_on_ntfs_is_linked_not_copied(job, fake_pool, root_records, monkeypatch, seen, osa):
	# FAILS: [delete_and_create-osa] [delete_and_create-no_osa] 0.56 copies n/a, another inode: old_copy() and same_file() compare the
	# monitored mtime with the cut one exactly. [move-osa] [move-no_osa] 0.56 copies n/a in the move's batch: the move itself writes nothing
	# (only_attributes_differ() answers no there too, its tuple compare and same_contents() both exact), and the batch's verification then takes
	# n/a's cut time for a change and copies it (its replay, called from verify(): the build's probe of the stack on 0.56's code).
	# On a vault typed ntfs3, its copies cut, with Only Sync Attributes on and off, mv a n/a, a move keeping its name: seen as a delete and a
	# create (mkdir n first, in the batch: the watcher's events of a move into a folder made in it, as tests/test_no_copy_move.py's into_new()
	# gives them), which the copy step links from V0's a (old_copy(), same_file()); or as a move into the folder n V0 holds, which the replay
	# renames in the version, syncing or copying nothing where only_attributes_differ() answers no. Either way V1's n/a is V0's a by inode,
	# nothing copied or synced to it, and a full comparison after the batch makes no version. Beside the first, mkdir m; mv f m/g, which no
	# deleted name reaches, is copied, as on 0.56 (tests/test_no_copy_move.py's test_a_renamed_move_is_charged pins it on an exact vault)
	fake_pool.add_mount(job.vault, 'ntfs3')
	cut = cut_to_100_ns(monkeypatch, job.job_vault)
	versions = l1_first_version(job, {'a': 'a' * 5000, 'f': 'f' * 5000} if seen == 'delete_and_create' else {'a': 'a' * 5000, 'n/k': 'k'})
	assert cut
	writes = writes_to_the_version(monkeypatch)
	if seen == 'move':
		os.rename(at(job, 'a'), at(job, 'n/a'))
		versions = watched(job, ('move', at(job, 'n/a'), at(job, 'a')), only_sync_attributes=osa)
		assert writes == []
	else:
		for folder, old, new in (('n', 'a', 'n/a'), ('m', 'f', 'm/g')):
			os.mkdir(at(job, folder))
			os.rename(at(job, old), at(job, new))
		versions = watched(job, ('delete', at(job, 'a')), ('create', at(job, 'n') + '/'), ('delete', at(job, 'f')), ('create', at(job, 'm') + '/'),
			only_sync_attributes=osa)
		assert writes == [('copy', 'm/g')] and not reads_the_file_before(versions[-1], 'm/g', 'f')
	assert len(versions) == 2 and reads_the_file_before(versions[-1], 'n/a', 'a')
	assert run_backup(job, only_sync_attributes=osa) == versions


@pytest.mark.parametrize('kind', ['file', 'folder'])
def test_a_lone_attrib_that_changes_nothing_on_ntfs_drops_out(job, fake_pool, root_records, monkeypatch, kind):
	# FAILS: [file] [folder] 0.56 makes a version: the drop-out check's matches_row() takes the cut time for a change (a modify of a, an attrib
	# of d), and so does the comparison of the places the batch touched.
	# On a vault typed ntfs3, its copies cut: a lone attrib event of a (or of the folder d) that changed nothing makes no version
	fake_pool.add_mount(job.vault, 'ntfs3')
	cut = cut_to_100_ns(monkeypatch, job.job_vault)
	versions = l1_first_version(job)
	assert cut
	assert watched(job, ('attrib', at(job, 'a') if kind == 'file' else at(job, 'd') + '/')) == versions


def test_a_pool_of_xfs_and_ntfs_takes_the_larger_unit(job, fake_pool, root_records, monkeypatch):
	# FAILS: 0.56 makes a version at each full comparison (the ntfs3 disk's cut times, as test 1).
	# The job vault on a fake pool of an xfs disk and an ntfs3 disk, each typed in the table, as the pool's own types are read at each disk's
	# place; the copies cut as the ntfs3 disk cuts them (the fake pool keeps every file in the pool's own folder, so all are cut there, as when
	# all land on that disk): V0, then three full comparisons make no version
	fake_pool.add(job.vault, ['a', 'b'], ['xfs', 'ntfs3'])
	cut = cut_to_100_ns(monkeypatch, job.job_vault)
	versions = l1_first_version(job)
	assert cut
	for _ in range(3):
		assert run_backup(job) == versions


def test_a_job_vault_reached_through_a_link_onto_ntfs_takes_its_unit(job, fake_pool, root_records, monkeypatch, tmp_path):
	# FAILS: 0.56 makes a version at each full comparison.
	# Review Focus 2 (/backup -> /mnt/ntfs/backup, a common way to name a vault): the job's Vault Path a symlink to a folder on a mount typed
	# ntfs3, the link itself on the root's mount (ext4 in the fake table): the unit comes from the mount holding the vault's real path, as
	# VaultNames reads it, so V0, then three full comparisons make no version
	backup = os.path.join(fake_pool.add_mount(str(tmp_path / 'ntfs'), 'ntfs3'), 'backup')
	os.mkdir(backup)
	os.rmdir(job.vault)
	os.symlink(backup, job.vault)
	cut = cut_to_100_ns(monkeypatch, backup)
	versions = l1_first_version(job)
	assert cut and os.path.realpath(versions[0]).startswith(backup + '/')
	for _ in range(3):
		assert run_backup(job) == versions


def test_a_time_before_1970_on_an_ntfs_vault_makes_no_version(job, fake_pool, root_records, monkeypatch):
	# FAILS: 0.56 makes a version at each full comparison.
	# Review Focus 3 (files out of old archives): on a vault typed ntfs3, V0 of L1's shape with mtimes of -123456789 ns, the stand-in's floor cut
	# -123456800 (the premise), which floor division keeps in the monitored time's unit where a cut toward zero (-123456700) would not (ntfs3
	# converts a normalized timespec, tv_nsec never negative, so its cut is a floor: measured in the test VM, 2026-12-17 (-0.123456789 s read back as -123456800 ns), its conversion reasoned; the VM test measures one such file
	# on each driver): three full comparisons make no version
	fake_pool.add_mount(job.vault, 'ntfs3')
	cut = cut_to_100_ns(monkeypatch, job.job_vault)
	versions = l1_first_version(job, mtime_ns=-123456789)
	assert cut and os.lstat(os.path.join(versions[0], 'a')).st_mtime_ns == -123456800
	for _ in range(3):
		assert run_backup(job) == versions


@pytest.mark.parametrize('typed', ['ntfs3', 'xfs'])
def test_a_scan_of_a_folder_takes_the_vaults_unit_on_a_manifest_it_opens(job, fake_pool, root_records, monkeypatch, typed):
	# FAILS: [ntfs3] 0.56 compares each file of d with its cut copy exactly (the stand-in's cut, L1): the scan finds a modify of d/c.
	# pin: [xfs] the same scan finds d/c as a modify, as the exact compare finds the cut copy different (it passes on 0.56 too), which shows
	# the scan compares and the cut moves a time.
	# The scan the watcher asks for of a folder (the backuper passes it the manifest it opened at its start, whose unit is 1, its default, until the
	# scan sets it; this test gives none, as tests/test_r_scan.py does, so the scan opens one, also at unit 1): V0 of L1's shape, its copies cut,
	# then rv.compare_scanned_folders() as tests/test_r_scan.py calls it, for d. On a vault typed ntfs3 it finds no entry, as the unit it sets from
	# the batch's mount table, before the first comparison, is 100 ns; typed xfs it keeps unit 1 and finds d/c
	fake_pool.add_mount(job.vault, typed)
	cut = cut_to_100_ns(monkeypatch, job.job_vault)
	l1_first_version(job)
	assert cut
	entries = OrderedDict()
	_, manifest, full = rv.compare_scanned_folders(entries, [at(job, 'd')], job.job_name, job.monitor, job.vault)
	assert not full and manifest is not None
	manifest.close()
	if typed == 'ntfs3':
		assert list(entries) == []
	else:
		assert entries[at(job, 'd/c')].event == 'modify'


# ---- round 0.56.2, spec section 7 (V-LX and V-LX2, the test VM, 2026-12-17 and 2026-12-19; the main session's rulings of 2026-12-19, R7-1 and
# R7-2): an extended attribute's name is compared, recorded and removed only where it starts with one of the kernel's namespaces
# (rv.XATTR_NAMESPACES), so the names ntfs3 lists of its own ($LXUID, $LXGID, $LXMOD and $LXDEV, an entry's owner, group, mode and device
# number) make no version and are never removed; a resumed restore compares times at 100 ns; a size is compared for a regular file alone.
# ntfs3_names() stands in for ntfs3's listing, which the container's filesystems cannot hold (they refuse a name without a namespace)

# one name in each of the eight namespaces include/uapi/linux/xattr.h defines, which every listing keeps: test 1 pins rv.XATTR_NAMESPACES by them
EACH_NAMESPACE = ('btrfs.probe', 'gnu.probe', 'os2.probe', 'osx.probe', 'security.probe', 'system.probe', 'trusted.probe', 'user.probe')
# a name a Windows system writes into an entry's extended attributes, which ntfs3 lists as it lists its own (spec section 7, Opus F2: from memory of
# the driver's source, not run)
ESBCACHE = '$KERNEL.PURGE.ESBCACHE'
# the names ntfs3_names() answers a set or a removal of itself: those it lists of its own
NTFS3_OWN = ('$LXUID', '$LXGID', '$LXMOD', '$LXDEV', ESBCACHE)


def ntfs3_names(monkeypatch, root, extra=()) -> dict:
	'''
	A stand-in for the extended attributes ntfs3 lists of its own (V-LX, the test VM, 2026-12-17), by os.listxattr, os.getxattr, os.setxattr and
	os.removexattr, each wrapping the one current at this setup (conftest's and root_meta_store()'s stand-ins keep answering): every entry at or
	under root but a symlink (ntfs3 lists none on a link until its owner is set) lists, beside its own names, $LXUID, $LXGID and $LXMOD, with
	$LXDEV on a character or block device node and ESBCACHE on a regular file, and the names of extra; their values as V-LX read them, the
	entry's owner, group, mode and device number (major << 20 | minor) as little-endian 32-bit numbers from its stat at the call (so a chmod
	writes them again, as ntfs3's does: V-LX step 4), ESBCACHE's and extra's fixed. A descriptor is the file it names. A set or a removal of one
	of NTFS3_OWN is answered here: done at or under root (nothing kept: the values follow the stat), EOPNOTSUPP elsewhere, as ext4 refuses one
	(V-LX step 8). Returns the calls it answered: 'list' (the paths whose listing it added to), 'get', 'set' and 'remove' ((name, path) each).
	'''
	root = os.path.abspath(root)
	calls = {'list': [], 'get': [], 'set': [], 'remove': []}
	answered = set(NTFS3_OWN) | set(extra)
	real_list, real_get, real_set, real_remove = os.listxattr, os.getxattr, os.setxattr, os.removexattr
	def named(path):
		return os.readlink(f'/proc/self/fd/{path}') if isinstance(path, int) else os.path.abspath(os.fsdecode(path))
	def under(where):
		return where == root or where.startswith(root + '/')
	def names_of(path, follow_symlinks):
		# where path is, and the names and values this stand-in lists for it: none where it is not at or under root
		where = named(path)
		if not under(where):
			return where, {}
		st = os.fstat(path) if isinstance(path, int) else os.stat(where, follow_symlinks=follow_symlinks)
		if stat.S_ISLNK(st.st_mode):
			return where, {}
		values = {'$LXUID': st.st_uid.to_bytes(4, 'little'), '$LXGID': st.st_gid.to_bytes(4, 'little'), '$LXMOD': st.st_mode.to_bytes(4, 'little')}
		if stat.S_ISCHR(st.st_mode) or stat.S_ISBLK(st.st_mode):
			values['$LXDEV'] = (os.major(st.st_rdev) << 20 | os.minor(st.st_rdev)).to_bytes(4, 'little')
		if stat.S_ISREG(st.st_mode):
			values[ESBCACHE] = b'\x01\x00\x00\x00'
		values.update((name, b'1') for name in extra)
		return where, values
	def listxattr(path=None, *, follow_symlinks=True):
		found = real_list(path, follow_symlinks=follow_symlinks)
		if path is None:
			return found
		where, values = names_of(path, follow_symlinks)
		if values:
			calls['list'].append(where)
		return found + [name for name in values if name not in found]
	def getxattr(path, attribute, *, follow_symlinks=True):
		where, values = names_of(path, follow_symlinks) if attribute in answered else (None, {})
		if attribute not in values:
			return real_get(path, attribute, follow_symlinks=follow_symlinks)
		calls['get'].append((attribute, where))
		return values[attribute]
	def changing(kind, real):
		def change(path, attribute, *args, follow_symlinks=True):
			if attribute not in NTFS3_OWN:
				return real(path, attribute, *args, follow_symlinks=follow_symlinks)
			where = named(path)
			calls[kind].append((attribute, where))
			if not under(where):
				raise OSError(errno.EOPNOTSUPP, os.strerror(errno.EOPNOTSUPP), where)
		return change
	monkeypatch.setattr(os, 'listxattr', listxattr)
	monkeypatch.setattr(os, 'getxattr', getxattr)
	monkeypatch.setattr(os, 'setxattr', changing('set', real_set))
	monkeypatch.setattr(os, 'removexattr', changing('remove', real_remove))
	return calls


@pytest.mark.parametrize('listing', ['xattr_names', 'xattrs_differ', 'entry_metadata', 'entry_metadata_of_a_descriptor', 'extended_attributes'])
def test_a_listing_leaves_out_a_name_without_a_kernel_namespace(tmp_path, monkeypatch, listing):
	# FAILS: 0.56.1 counts $LXUID, $LXGID, $LXMOD and $KERNEL.PURGE.ESBCACHE as the entry's own; a name of each of the eight namespaces counted.
	# Spec section 7's test 1: a regular file under a root whose entries list ntfs3's own names (ntfs3_names()), beside one name of each of the eight
	# namespaces (the stand-in's too: the container refuses most of them to uid 65534). Each listing reads the eight and none of ntfs3's:
	# xattr_names(), entry_metadata() of the path and of a descriptor, extended_attributes(); xattrs_differ() reads the values of the eight alone
	# (the names it compares) and finds no difference between the file and a twin under the root at another mode, which ntfs3 lists as $LXMOD
	root = tmp_path / 'root'
	root.mkdir()
	path, twin = str(root / 'f'), str(root / 'twin')
	for each, mode in ((path, 0o644), (twin, 0o600)):
		write(each, 'f')
		os.chmod(each, mode)
	calls = ntfs3_names(monkeypatch, str(root), EACH_NAMESPACE)
	differ = None
	if listing == 'xattr_names':
		found = rv.xattr_names(path)
	elif listing == 'xattrs_differ':
		differ = rv.xattrs_differ(path, twin)
		found = [name for name, where in calls['get'] if where == path]
	elif listing == 'entry_metadata':
		found = [name for name, _ in rv.entry_metadata(path)[4]]
	elif listing == 'entry_metadata_of_a_descriptor':
		fd = os.open(path, os.O_RDONLY)
		try:
			found = [name for name, _ in rv.entry_metadata(fd)[4]]
		finally:
			os.close(fd)
	else:
		found = list(rv.extended_attributes(path))
	# a host that labels new files lists security.selinux too, which extended_attributes() leaves out and the others read: not a name this test sets
	assert calls['list'] and sorted(name for name in found if name != 'security.selinux') == sorted(EACH_NAMESPACE)
	assert differ in (None, False)


def test_a_sync_onto_a_vault_entry_listing_ntfs3s_names_removes_none(tmp_path, monkeypatch):
	# FAILS: 0.56.1's drop_xattrs_missing_from() removes all three, and $KERNEL.PURGE.ESBCACHE of the file.
	# Spec section 7's test 2: copy_file_meta() from a monitored file and folder outside the root, holding no extended attribute, onto their copies
	# under a root whose entries list ntfs3's own names (ntfs3_names(): a vault on ntfs3): no removal of a name the copies list without a namespace,
	# and the sync done, the modes copied. On ntfs3 the sync's chmod writes the three again (V-LX steps 4 and 7), so 0.56.1's removals left the copy
	# right too: they are calls the rule spares, and a removal no sync makes
	monitored, vault = tmp_path / 'monitored', tmp_path / 'vault'
	for top in (monitored, vault):
		(top / 'd').mkdir(parents=True)
		write(str(top / 'f'), 'f')
	for rel, mode in (('f', 0o640), ('d', 0o750)):
		os.chmod(monitored / rel, mode)
	calls = ntfs3_names(monkeypatch, str(vault))
	assert [rv.copy_file_meta(str(monitored / rel), str(vault / rel)) for rel in ('f', 'd')] == [True, True]
	assert calls['list'] and calls['remove'] == []
	assert [stat.S_IMODE(os.lstat(vault / rel).st_mode) for rel in ('f', 'd')] == [0o640, 0o750]


@pytest.mark.parametrize('source', ['listing', 'record'])
def test_restore_folder_meta_sets_every_listed_name_and_a_record_holds_the_namespaced_ones_alone(tmp_path, monkeypatch, source):
	# FAILS: [listing] 267bcdc's restore_folder_meta() lists the vault folder by the namespaces, so it tries a set of none of the three, where 0.56.1
	# set every name the vault folder lists, as copystat() and cp -a do (the main session's ruling R7-4). pin: [record] tries none on both (0.56.1's
	# fails it: its record held the names).
	# Spec section 7's test 3, by R7-4's rule: restore_folder_meta() of a version folder under a root whose entries list ntfs3's own names
	# (ntfs3_names(): a vault on ntfs3) onto a folder a restore made outside it (which refuses them as ext4 does, a failure passed): [listing]
	# from the vault folder's listing, which tries a set of each of $LXUID, $LXGID and $LXMOD; [record] with top, from the version's record of the
	# monitored root (root_meta_store()'s), holding them as 0.56.1 recorded an ntfs3 root (V-LX's extra (a)) beside user.a, which reads without
	# them (decode_root_meta()): no set of a name without a namespace. The folder gets its mode, the vault folder's or the record's
	from tests.test_restore_in_place import root_meta_store
	store, _ = root_meta_store(monkeypatch)
	vault = tmp_path / 'vault'
	held, dest = vault / 'V0--x', tmp_path / 'out'
	held.mkdir(parents=True)
	dest.mkdir()
	os.chmod(held, 0o750)
	owner = os.geteuid().to_bytes(4, 'little'), os.getegid().to_bytes(4, 'little')
	store[os.path.realpath(held)] = rv.encode_root_meta(rv.RootMeta(os.geteuid(), os.getegid(), 0o710, 1, 2, {'$LXUID': owner[0],
		'$LXGID': owner[1], '$LXMOD': (stat.S_IFDIR | 0o710).to_bytes(4, 'little'), 'user.a': b'1'}, None, False))
	calls = ntfs3_names(monkeypatch, str(vault))
	assert rv.restore_folder_meta(str(held), str(dest), top=source == 'record') is None
	assert calls['list'] and sorted(name for name, _ in calls['set']) == (['$LXGID', '$LXMOD', '$LXUID'] if source == 'listing' else [])
	assert stat.S_IMODE(os.lstat(dest).st_mode) == (0o710 if source == 'record' else 0o750)


@pytest.mark.parametrize('lists', ['source_a_driver_name', 'vault_folder_a_driver_name', 'neither'])
def test_a_new_folders_fast_path_judges_its_source_by_the_whole_listing_and_its_vault_folder_by_the_namespaces(tmp_path, monkeypatch, lists):
	# FAILS: [source_a_driver_name] 267bcdc's copy_new_folder_meta() lists its source by the namespaces too, so a folder whose source holds only a
	# name without one takes the three requests, and copystat() never copies that name where the vault takes it, as it does for a file
	# (the main session's ruling R7-4). pin: [vault_folder_a_driver_name] and [neither] take the fast path on both.
	# The folder-copy half of spec section 7's test 3, by R7-4's rule: copy_new_folder_meta() of a monitored folder onto its new folder in a version
	# being written, the entries of one of the two roots listing ntfs3's own names (ntfs3_names(), $LXUID, $LXGID and $LXMOD on a folder):
	# [source_a_driver_name] (a monitored folder on ntfs3) goes to copy_file_meta(), whose copystat() tries a set of each of the three on the vault
	# folder (refused as ext4 refuses them, a failure it passes); [vault_folder_a_driver_name] (a vault on ntfs3, whose chmod writes the three
	# again, V-LX step 4) and [neither] take the fast path, and copy_file_meta() is not called (asserted, with the final mode and mtime: the
	# fast path's requests for the owner and the times are not counted here, nor is a vault folder holding a name of a namespace, which the
	# fast path must refuse: no case puts one there, and on a host that labels new files none of the cases reaches the fast path). A host that labels
	# new files (security.selinux) lists that name, which is of a kernel namespace, on both folders: the source's whole listing then holds a
	# name, so every case goes to copy_file_meta(), as on 0.56.1, and the route expected is read from the folders' real listings first
	monitored, vault = tmp_path / 'monitored', tmp_path / 'vault'
	for top in (monitored, vault):
		(top / 'd').mkdir(parents=True)
	os.chmod(monitored / 'd', 0o750)
	os.utime(monitored / 'd', ns=(L1_MTIME_NS, L1_MTIME_NS))
	source, folder = str(monitored / 'd'), str(vault / 'd')
	labelled = bool(rv.xattr_names(source, whole=True) or rv.xattr_names(folder))
	calls = {'set': []}
	if lists != 'neither':
		calls = ntfs3_names(monkeypatch, str(vault if lists == 'vault_folder_a_driver_name' else monitored))
	taken, real = [], rv.copy_file_meta
	monkeypatch.setattr(rv, 'copy_file_meta', lambda *args: taken.append(args[:2]) or real(*args))
	assert rv.copy_new_folder_meta(source, folder, os.lstat(source)) is True
	assert taken == ([(source, folder)] if lists == 'source_a_driver_name' or labelled else [])
	assert sorted(name for name, _ in calls['set']) == (['$LXGID', '$LXMOD', '$LXUID'] if lists == 'source_a_driver_name' else [])
	st = os.lstat(folder)
	assert (stat.S_IMODE(st.st_mode), st.st_mtime_ns) == (0o750, L1_MTIME_NS)


def test_a_root_record_holding_ntfs3s_names_reads_without_them():
	# FAILS: 0.56.1's decode_root_meta() keeps them, and root_meta_differs() against a reading without them is True.
	# Spec section 7's test 4, point (a): a record 0.56.1 wrote of a monitored root that is a folder on ntfs3 holds $LXUID, $LXGID and $LXMOD (V-LX's
	# extra (a), its values those of that run's 0750 1000:1000 folder) beside user.a: read, it holds user.a alone, so the root as a batch now reads
	# it, without them, is no change, and the upgrade makes no version
	owner = (1000).to_bytes(4, 'little')
	record = rv.encode_root_meta(rv.RootMeta(1000, 1000, 0o750, 3, 4, {'$LXUID': owner, '$LXGID': owner, '$LXMOD': b'\xe8A\x00\x00', 'user.a': b'1'},
		None, False))
	kept = rv.decode_root_meta(record)
	assert kept.xattrs == {'user.a': b'1'}
	assert not rv.root_meta_differs(kept, rv.RootMeta(1000, 1000, 0o750, 9, 4, {'user.a': b'1'}, None, False))


@pytest.mark.parametrize('name, value, reads', [('$LXMOD', '5', True), ('$KERNEL.PURGE.ESBCACHE', 'null', True), ('$LXMOD', '"not base64!"', True),
	('user.a', '5', False)], ids=['number_under_a_driver_name', 'null_under_a_driver_name', 'not_base64_under_a_driver_name', 'number_under_a_namespaced_name'])
def test_a_damaged_value_under_a_name_without_a_namespace_reads_as_nothing(name, value, reads):
	# FAILS: [number_under_a_driver_name] [null_under_a_driver_name] 267bcdc's decode_root_meta() checks every value is a string before it drops a name
	# without a namespace, so a record holding "$LXMOD": 5 raises ValueError, and a whole-job restore falls back to the version folder's own metadata
	# with a warning, a batch's root as one that cannot be read. pin: [not_base64_under_a_driver_name] reads on both (a name without a namespace is
	# not decoded); [number_under_a_namespaced_name] raises on both (a value the daemon reads must be a string).
	# A record holding a damaged value under a name without a namespace (a driver's own, which decode_root_meta() never reads) reads as the
	# namespaced names alone, as its docstring says: a damaged value costs the record only where the daemon would read it
	record = ('{"v":1,"uid":1,"gid":2,"mode":1512,"atime_ns":3,"mtime_ns":4,"xattrs":{"%s":%s,"user.b":"AGI="}}' % (name, value)).encode('ascii')
	if reads:
		assert rv.decode_root_meta(record).xattrs == {'user.b': b'\x00b'}
	else:
		with pytest.raises(ValueError):
			rv.decode_root_meta(record)


@pytest.mark.parametrize('dest', ['inside_one_unit', 'across_a_boundary', 'equal'])
def test_already_restored_compares_the_mtime_at_100_ns(tmp_path, dest):
	# FAILS: [inside_one_unit] 0.56.1 compares exactly. pin: [across_a_boundary] False on both; [equal] True on both.
	# Spec section 7's test 5, point (c) (R7-2): a resumed restore's look at a file it restored compares the mtime at 100 ns, whatever the target
	# (NTFS keeps 100-ns units, a CIFS share too, and a pool's disk may be either), the rest as before. On the container's own filesystem, with no
	# stand-in: the vault file's mtime L1_MTIME_NS (...789, offset 89 of its unit) and the restored file's 89 ns below it (...700, NTFS's cut, L1):
	# True; 1 ns apart across a unit's boundary (...800 and ...799): False; equal: True
	source, copy = str(tmp_path / 'source'), str(tmp_path / 'copy')
	times = {'inside_one_unit': (L1_MTIME_NS, L1_MTIME_NS // 100 * 100), 'across_a_boundary': (L1_MTIME_NS + 11, L1_MTIME_NS + 10),
		'equal': (L1_MTIME_NS, L1_MTIME_NS)}[dest]
	for path, mtime_ns in zip((source, copy), times):
		write(path, 'same')
		os.chmod(path, 0o640)
		os.utime(path, ns=(mtime_ns, mtime_ns))
	assert rv.already_restored(source, copy) == (dest != 'across_a_boundary')


@pytest.mark.parametrize('osa', [True, False], ids=['osa', 'no_osa'])
@pytest.mark.parametrize('side', ['vault', 'monitored'])
def test_ntfs3s_own_names_make_no_version_and_a_move_is_linked(job, fake_pool, root_records, monkeypatch, capsys, side, osa):
	# FAILS: 0.56.1 makes a version of attribute rows at the full comparison and at the chmod's batch, and copies n/a.
	# Spec section 7's test 6, with Only Sync Attributes on and off, on a stand-in of ntfs3's own names (ntfs3_names()): [vault] listed on a vault the
	# mount table types ntfs3, its copies cut to 100 ns (cut_to_100_ns()): the deferred entry's outcomes (1), (3) and (4); [monitored] listed on the
	# monitored tree, the vault untyped (outcome (5): an ext4, XFS or f2fs vault refuses such a name, as the stand-in does off its root). V0 of a
	# (5,000 bytes), b and d/c; b changed and its batch, which records its read time, then a full comparison at once, inside the daemon's 10-s
	# margin: no version; a chmod of b to its own mode and its batch: no version (the attrib drops out); mkdir n; mv a n/a, seen as a delete and a
	# create, and its batch: its n/a is the version before's a by inode, nothing copied or synced to it; then a full comparison: no version
	typed = side == 'vault'
	cut = cut_to_100_ns(monkeypatch, job.job_vault) if typed else None
	if typed:
		fake_pool.add_mount(job.vault, 'ntfs3')
	calls = ntfs3_names(monkeypatch, job.job_vault if typed else job.monitor)
	l1_tree(job, {'a': 'a' * 5000, 'b': 'b', 'd/c': 'c'})
	versions = run_backup(job, only_sync_attributes=osa)
	assert len(versions) == 1 and (cut or not typed)
	write(at(job, 'b'), 'b, changed')
	versions = watched(job, ('modify', at(job, 'b')), matched_since=time.time_ns(), only_sync_attributes=osa)
	assert len(versions) == 2
	assert run_backup(job, only_sync_attributes=osa) == versions
	os.chmod(at(job, 'b'), stat.S_IMODE(os.lstat(at(job, 'b')).st_mode))
	assert watched(job, ('attrib', at(job, 'b')), only_sync_attributes=osa) == versions
	os.mkdir(at(job, 'n'))
	os.rename(at(job, 'a'), at(job, 'n/a'))
	writes = writes_to_the_version(monkeypatch)
	versions = watched(job, ('delete', at(job, 'a')), ('create', at(job, 'n') + '/'), only_sync_attributes=osa)
	assert len(versions) == 3 and reads_the_file_before(versions[-1], 'n/a', 'a') and writes == []
	assert run_backup(job, only_sync_attributes=osa) == versions
	# nor is a driver's name one that a copy lacks
	assert calls['list'] and 'without its extended attributes' not in ''.join(capsys.readouterr())


@pytest.mark.parametrize('kind', ['character_device', 'fifo', 'regular_file'])
def test_a_size_is_compared_for_a_regular_file_alone(tmp_path, kind):
	# FAILS: [character_device] [fifo] 0.56.1 answers modify for a size of 24 against 0. pin: [regular_file] modify on both.
	# Spec section 7's test 7, the size of a node: ntfs-3g with permissions reports a device node's size as 24 (0 on ext4: V-LX2 (b) and (c)), which
	# the row read from the vault holds, so 0.56.1 made a version of modify rows for each node at every full comparison there. compare_monitor_entry()
	# of a monitored entry against its row holding a size of 24, its mtime, mode and owner the entry's: a character device node (an os.stat_result
	# made here, as mknod needs root) of size 0: None; a FIFO (mkfifo) of size 0: None; a regular file of 3 bytes: modify
	path = str(tmp_path / kind)
	if kind == 'character_device':
		st = os.stat_result((stat.S_IFCHR | 0o640, 1, 1, 1, os.geteuid(), os.getegid(), 0, 1, 1, 1), {'st_mtime_ns': L1_MTIME_NS,
			'st_rdev': os.makedev(240, 7)})
	else:
		if kind == 'fifo':
			os.mkfifo(path, 0o640)
		else:
			write(path, 'abc')
		st = os.lstat(path)
	record = rv.ManifestRecord(rv.entry_kind(st.st_mode), 24, st.st_mtime_ns, st.st_mode, st.st_uid, st.st_gid, None, None, 0)
	assert rv.compare_monitor_entry(path, st, record) == ('modify' if kind == 'regular_file' else None)


@pytest.mark.parametrize('kind', ['character_device', 'fifo', 'socket', 'folder', 'regular_file'])
def test_same_contents_opens_no_entry_that_is_not_a_regular_file(tmp_path, monkeypatch, kind):
	# FAILS: [character_device] [fifo] [socket] [folder] 89c2371's same_contents() hashes an entry of equal size and mtime that is not a regular
	# file, and hash_file() opens it before it refuses it (a device node's open runs its driver's open(): a serial port's modem lines, a tape's
	# rewind): the stand-in sees the opens, 'assert [...] == []'. pin: [regular_file] True, the two files opened once each, on both.
	# A pre-existing open, made not to happen (the main session's ruling after Task 14b's review): same_contents() of a monitored entry and the copy
	# the version holds, each a character device node (the container's /dev/null twice: both lstat the same node, size 0 and one mtime; never opened
	# here, the stand-in refuses at once), a FIFO, a socket (made by mknod) or an empty folder each (equal size and mtime set; the same branch
	# answers all three: Haiku's point 2 on Task 3's last fix, P9) or a regular file each (the same bytes, the same mtime). The answer is False
	# for the nodes and the folders with no open() of either, True for the files, which are opened by the hash. The stand-in records and refuses
	# only an open of the two paths made by this test's own thread, so another thread's open meanwhile (of /dev/null too) cannot fail it
	# (Opus's nit on that fix, P3)
	if kind == 'character_device':
		source = copy = '/dev/null'
	else:
		source, copy = str(tmp_path / 'source'), str(tmp_path / 'copy')
		for path in (source, copy):
			if kind == 'fifo':
				os.mkfifo(path, 0o640)
			elif kind == 'socket':
				os.mknod(path, stat.S_IFSOCK | 0o640)
			elif kind == 'folder':
				os.mkdir(path)
			else:
				write(path, 'same')
			os.utime(path, ns=(L1_MTIME_NS, L1_MTIME_NS))
		assert os.lstat(source).st_size == os.lstat(copy).st_size
	opened, real, caller = [], os.open, threading.get_ident()
	def open_recording(path, *args, **kwargs):
		if os.fspath(path) in (source, copy) and threading.get_ident() == caller:
			opened.append(os.fspath(path))
			if kind == 'character_device':
				raise OSError(errno.EIO, os.strerror(errno.EIO), path)
		return real(path, *args, **kwargs)
	monkeypatch.setattr(os, 'open', open_recording)
	assert rv.same_contents(source, copy) == (kind == 'regular_file')
	monkeypatch.undo()
	assert opened == ([source, copy] if kind == 'regular_file' else [])


def test_the_oracle_reads_no_name_without_a_namespace(tmp_path, monkeypatch):
	# FAILS: on the base, 8d1b8bd, the oracle's xattrs_of() lists them; the filter by the namespaces came in with 267bcdc, so the test passes from
	# there on, 488726f included.
	# Spec section 7's test 8: the crash and pool tests' oracle (tests/vault_oracle.py) reads an entry's extended attributes, and a version's record
	# of the monitored root, by the daemon's rule (rv.XATTR_NAMESPACES): a file under a root whose entries list ntfs3's own names (ntfs3_names()) reads
	# as holding none, and a record holding $LXUID, $LXGID and $LXMOD beside user.a (as 0.56.1 recorded an ntfs3 root) as holding user.a alone
	from tests.test_restore_in_place import root_meta_store
	from tests.vault_oracle import root_record_view, xattrs_of
	store, _ = root_meta_store(monkeypatch)
	version = tmp_path / 'vault' / 'V0--x'
	version.mkdir(parents=True)
	write(str(version / 'f'), 'f')
	owner = os.geteuid().to_bytes(4, 'little')
	store[os.path.realpath(version)] = rv.encode_root_meta(rv.RootMeta(os.geteuid(), os.geteuid(), 0o750, 1, 2, {'$LXUID': owner, '$LXGID': owner,
		'$LXMOD': (stat.S_IFDIR | 0o750).to_bytes(4, 'little'), 'user.a': b'1'}, None, False))
	calls = ntfs3_names(monkeypatch, str(tmp_path / 'vault'))
	# a host that labels new files lists security.selinux, which a namespace keeps: not a name of ntfs3's
	assert [name for name, _ in xattrs_of(str(version / 'f')) if name != 'security.selinux'] == [] and calls['list']
	assert root_record_view(str(version)).xattrs == (('user.a', b'1'),)


# ---- round 0.56.2, spec section 7's device part [Q126] (a), chief's decision of 2026-12-20, the vault side: on a vault the mount table types
# ntfs3, or a pool with an ntfs3 disk at its place, a character or block device node whose number is not 0:0 is left out with its NOT BACKED UP
# line, as ntfs3 before Linux 7.1 reads every node's number back as 0:0 once it loads it again (V-LX2, the test VM, 2026-12-19); a node at 0:0 is
# kept (an overlayfs whiteout is a real c 0:0, which reads back right). The container cannot make a device node (mknod needs CAP_MKNOD), so
# device_nodes() answers a FIFO's lstat as a node's; the VM test V6 (tests/test_privileged.py) runs real ones: its three cases ran in the test VM
# in Task 19's session B, on ce795e6's code under Linux 7.0.14, 20 of 20 each, its ntfs-3g and ntfs3 cases failing on 0.56.1 and its monitored
# ntfs3 case a pin there

# the cause in the NOT BACKED UP line of such a node on a vault typed ntfs3 off a pool
DEVICE_LINE = "the vault's filesystem (ntfs3) may be read under a kernel before Linux 7.1, whose ntfs3 does not read a device number back once it loads the node again"


def device_nodes(monkeypatch, nodes) -> list:
	'''
	A stand-in for os.lstat (wrapping the one current at this setup) that answers for a FIFO whose name is a key of nodes, wherever it is (in the
	monitored tree and as a version's copy alike, which cp -a makes a FIFO too, so the two read as one node, as the daemon reads both through
	os.lstat), as for the device node nodes[name] gives: (stat.S_IFCHR or stat.S_IFBLK, its number), its permissions, owner, size and times the
	FIFO's. The paths it answered for, so a test asserts it was reached. A node made (refused_by_vault() makes one to ask whether the vault takes its kind) is a FIFO too.
	'''
	real, answered, mknod = os.lstat, [], os.mknod
	monkeypatch.setattr(os, 'mknod', lambda path, mode, device=0: mknod(path, stat.S_IFIFO | stat.S_IMODE(mode)))
	def lstat(path, *args, **kwargs):
		st = real(path, *args, **kwargs)
		name = os.path.basename(os.fsdecode(path))
		if name in nodes and stat.S_ISFIFO(st.st_mode):
			kind, rdev = nodes[name]
			answered.append(os.fsdecode(path))
			return os.stat_result((kind | stat.S_IMODE(st.st_mode),) + tuple(st)[1:], {'st_atime': st.st_atime, 'st_mtime': st.st_mtime,
				'st_ctime': st.st_ctime, 'st_atime_ns': st.st_atime_ns, 'st_mtime_ns': st.st_mtime_ns, 'st_ctime_ns': st.st_ctime_ns, 'st_rdev': rdev,
				'st_blksize': st.st_blksize, 'st_blocks': st.st_blocks})
		return st
	monkeypatch.setattr(os, 'lstat', lstat)
	return answered


@pytest.mark.parametrize('node', ['char_on_an_ntfs3_vault', 'block_on_an_ntfs3_vault', 'char_on_a_pool_with_an_ntfs3_disk', 'char_at_0_0_on_an_ntfs3_vault',
	'block_at_0_0_on_an_ntfs3_vault', 'char_at_0_0_on_xfs', 'char_on_xfs', 'fifo', 'regular_file'])
def test_a_device_node_on_an_ntfs3_vault_is_left_out(job, fake_pool, root_records, monkeypatch, capsys, node):
	# [Q126] FAILS: [char_on_an_ntfs3_vault] [block_on_an_ntfs3_vault] [char_on_a_pool_with_an_ntfs3_disk] 0.56.1 has no such rule: V0 holds n, with
	# no line. pin: [char_at_0_0_on_an_ntfs3_vault] [block_at_0_0_on_an_ntfs3_vault] [char_at_0_0_on_xfs] [char_on_xfs] [fifo] [regular_file] V0
	# holds n, with no line, on both ([block_at_0_0_on_an_ntfs3_vault] added with Task 14b's device part's leftovers).
	# Spec section 7's test 9 as Q126 (a) was decided (chief's decision of 2026-12-20, the vault side; a node at 0:0 kept), through the daemon's door
	# (run_backup(): V0's walk, whose copies cp_af_copy_path() makes, asking vault_cannot_keep() of each source's lstat): a monitored n beside a.txt, on
	# a vault the mount table types ntfs3 (fake_pool.add_mount()) or xfs, or on a stand-in pool of an xfs disk and an ntfs3 one at its place
	# (fake_pool.add()); n a character device node at 1:3, a block one at 7:0, or a character or block one at 0:0 (each a FIFO device_nodes()
	# answers as the node, asserted reached), a FIFO or a regular file. A node at a number other than 0:0 on ntfs3 is left out of V0 with its NOT
	# BACKED UP line, naming the disk on a pool; anything else is in V0, with no line
	fstype, kind, rdev = {'char_on_an_ntfs3_vault': ('ntfs3', stat.S_IFCHR, os.makedev(1, 3)), 'block_on_an_ntfs3_vault': ('ntfs3', stat.S_IFBLK,
		os.makedev(7, 0)), 'char_on_a_pool_with_an_ntfs3_disk': ('pool', stat.S_IFCHR, os.makedev(1, 3)), 'char_at_0_0_on_an_ntfs3_vault': ('ntfs3',
		stat.S_IFCHR, 0), 'block_at_0_0_on_an_ntfs3_vault': ('ntfs3', stat.S_IFBLK, 0), 'char_at_0_0_on_xfs': ('xfs', stat.S_IFCHR, 0), 'char_on_xfs':
		('xfs', stat.S_IFCHR, os.makedev(1, 3)), 'fifo': ('ntfs3', None, None), 'regular_file': ('ntfs3', None, None)}[node]
	if fstype == 'pool':
		disks = fake_pool.add(job.vault, ['a', 'b'], ['xfs', 'ntfs3'])
		cause = f"the vault's filesystem (ntfs3 on the pool's disk {disks[1]}) may be read under a kernel before Linux 7.1, whose ntfs3 does not read a device number back once it loads the node again"
	else:
		fake_pool.add_mount(job.vault, fstype)
		cause = DEVICE_LINE
	seed_monitor(job, {'a.txt': 'a'})
	path = at(job, 'n')
	if node == 'regular_file':
		write(path, 'n')
	else:
		os.mkfifo(path, 0o640)
	answered = device_nodes(monkeypatch, {} if kind is None else {'n': (kind, rdev)})
	capsys.readouterr()
	versions = run_backup(job)
	left_out = kind is not None and rdev != 0 and fstype != 'xfs'
	assert len(versions) == 1 and sorted(os.listdir(versions[0])) == (['a.txt'] if left_out else ['a.txt', 'n'])
	assert name_lines(capsys) == ({rv.shown(path): cause} if left_out else {})
	assert kind is None or at(job, 'n') in answered


def test_device_nodes_on_an_ntfs3_vault_are_left_out_at_each_door_and_a_whiteout_is_kept(job, fake_pool, root_records, monkeypatch, capsys):
	# [Q126] FAILS: 0.56.1 has no such rule: V0 holds dev/n, with no line.
	# The device rule at each of its doors, on a vault the mount table types ntfs3 (spec section 7, Q126 (a)), the nodes FIFOs device_nodes() answers
	# as device nodes (asserted reached): dev/n at 1:3 and dev/w at 0:0 (a whiteout's number) beside a.txt. V0 (V0's walk): a.txt, dev and dev/w,
	# not dev/n, with n's line. A full comparison: no version (n has no row, so its create comes again and drops out, entries_all_drop_out(),
	# with its line). A batch of the create of m, at 1:5, alone: no version, with m's line. A batch of a.txt changed with the creates of m and of
	# v, a node at 0:0 (the replay: TreeWriter.copy() into cp_af_copy_path()): a version holding a.txt's change and v, not m, with m's line once.
	# Then a full comparison: no version, with n's and m's lines
	fake_pool.add_mount(job.vault, 'ntfs3')
	seed_monitor(job, {'a.txt': 'a'})
	os.mkdir(at(job, 'dev'))
	for name in ('n', 'w'):
		os.mkfifo(at(job, f'dev/{name}'), 0o640)
	answered = device_nodes(monkeypatch, {'n': (stat.S_IFCHR, os.makedev(1, 3)), 'w': (stat.S_IFCHR, 0), 'm': (stat.S_IFCHR, os.makedev(1, 5)),
		'v': (stat.S_IFCHR, 0)})
	capsys.readouterr()
	versions = run_backup(job)
	assert len(versions) == 1 and version_names(job, 0) == ['a.txt', 'dev', 'dev/w']
	assert name_lines(capsys) == {rv.shown(at(job, 'dev/n')): DEVICE_LINE}
	assert run_backup(job) == versions
	assert name_lines(capsys) == {rv.shown(at(job, 'dev/n')): DEVICE_LINE}
	os.mkfifo(at(job, 'm'), 0o640)
	assert watched(job, ('create', at(job, 'm'))) == versions
	assert name_lines(capsys) == {rv.shown(at(job, 'm')): DEVICE_LINE}
	write(at(job, 'a.txt'), 'a2')
	os.mkfifo(at(job, 'v'), 0o640)
	versions = watched(job, ('modify', at(job, 'a.txt')), ('create', at(job, 'm')), ('create', at(job, 'v')))
	assert len(versions) == 2 and version_names(job, 1) == ['a.txt', 'dev', 'dev/w', 'v'] and read(os.path.join(versions[-1], 'a.txt')) == 'a2'
	assert name_lines(capsys) == {rv.shown(at(job, 'm')): DEVICE_LINE}
	assert run_backup(job) == versions
	assert name_lines(capsys) == {rv.shown(at(job, name)): DEVICE_LINE for name in ('dev/n', 'm')}
	assert {at(job, name) for name in ('dev/n', 'dev/w', 'm', 'v')} <= set(answered)


def test_a_device_nodes_line_is_true_where_the_version_keeps_what_was_at_its_path(job, fake_pool, root_records, monkeypatch, capsys):
	# [Q126] FAILS: on dcf997a the line ends '; left out of this version', where the version made keeps n as the file V0 backed up there.
	# On a vault the mount table types ntfs3: V0 of a.txt and n, a regular file; n then made a FIFO that device_nodes() answers as a character
	# device node at 1:3 (asserted reached), and a batch of a.txt's modify and n's modify (the replay: TreeWriter.copy(), whose record() keeps
	# the tree's n) makes V1, holding a.txt's change and n as the file it was, with n's one NOT BACKED UP line ending as NAME_BACKSLASH_END
	# begins: the vault keeps what it holds of it, and this version adds nothing of it. Where nothing was at the path the same line is true: the
	# door test above
	fake_pool.add_mount(job.vault, 'ntfs3')
	seed_monitor(job, {'a.txt': 'a', 'n': 'n'})
	versions = run_backup(job)
	assert len(versions) == 1 and read(os.path.join(versions[0], 'n')) == 'n'
	os.remove(at(job, 'n'))
	os.mkfifo(at(job, 'n'), 0o640)
	write(at(job, 'a.txt'), 'a2')
	answered = device_nodes(monkeypatch, {'n': (stat.S_IFCHR, os.makedev(1, 3))})
	capsys.readouterr()
	versions = watched(job, ('modify', at(job, 'a.txt')), ('modify', at(job, 'n')))
	out = capsys.readouterr()
	lines = [line for line in (out.out + out.err).splitlines() if 'NOT BACKED UP: ' in line]
	# n is checked to be a regular file before it is read: a copy door that no longer leaves the node out would have cp -a copy the monitored FIFO as
	# a FIFO into V1, whose read blocks for good (the run has no timeout), so the test fails there and does not hang
	assert len(versions) == 2
	kept = os.path.join(versions[-1], 'n')
	assert read(os.path.join(versions[-1], 'a.txt')) == 'a2' and os.path.isfile(kept) and read(kept) == 'n'
	assert len(lines) == 1 and lines[0].endswith(f'NOT BACKED UP: {rv.shown(at(job, "n"))}: {DEVICE_LINE}; the vault keeps what it holds of it, and this '
		'version adds nothing of it'), lines
	assert at(job, 'n') in answered


@pytest.mark.parametrize('fstype', ['ntfs3', 'xfs'])
def test_the_size_estimate_charges_nothing_for_a_device_node_the_copy_leaves_out(job, fake_pool, monkeypatch, fstype):
	# [Q126] FAILS: [ntfs3] on dcf997a get_unskipped_size_inodes() charges each node an inode (and its blocks, which the stand-in's FIFO has none
	# of: here only the inode count tells a charged node from one left out) though cp_af_copy_path() leaves it out, so against an inode
	# limit a batch's estimate can prune an older version the copy did not need ('assert (<bytes>, 4) == (<bytes>, 2)').
	# pin: [xfs] the nodes are copied, and charged, on both. The batch's name rule as do_backup() makes it (a VaultNames of the job vault over the
	# mount table, here the stand-in's, typing the vault ntfs3 or xfs; its devices set on ntfs3 alone, asserted), and the estimate of the creates
	# of dev/ (a folder holding a.txt and n) and of m, n and m FIFOs device_nodes() answers as character device nodes at 1:3 and 1:5 (asserted
	# reached): on ntfs3 dev/ and dev/a.txt alone are charged, the walk's node and the entry's nothing
	fake_pool.add_mount(job.vault, fstype)
	os.makedirs(job.job_vault, exist_ok=True)
	os.makedirs(at(job, 'dev'))
	write(at(job, 'dev/a.txt'), 'a')
	for rel in ('dev/n', 'm'):
		os.mkfifo(at(job, rel), 0o640)
	answered = device_nodes(monkeypatch, {'n': (stat.S_IFCHR, os.makedev(1, 3)), 'm': (stat.S_IFCHR, os.makedev(1, 5))})
	names = rv.VaultNames(job.job_vault, False, mount_table=rv.current_mount_table())
	assert (names.devices is not None) == (fstype == 'ntfs3'), names.devices
	entries = OrderedDict((path, rv.BackupEntryValues('t', 'create', None)) for path in (at(job, 'dev') + '/', at(job, 'm')))
	estimate = rv.get_backup_size_inode(entries, False, job.job_vault, job.monitor, version_bytes=0, vault_names=names)
	# what the estimate's own call reached, taken before the test's lstat below, which goes through the stand-in too
	reached = set(answered)
	block = os.statvfs(job.job_vault).f_frsize
	charged = [rv.vault_charge(os.lstat(at(job, rel)), block) for rel in ('dev', 'dev/a.txt', 'dev/n', 'm')]
	expected = (sum(charged[:2]), 2) if fstype == 'ntfs3' else (sum(charged), 4)
	assert estimate == expected
	assert {at(job, 'dev/n'), at(job, 'm')} <= reached


@pytest.mark.parametrize('marker', ['file', 'attribute', 'dangling_link', 'folder'])
def test_the_oracle_takes_a_marked_folder_off_the_root_filesystem_for_its_disk(tmp_path, monkeypatch, marker):
	# FAILS: on the base, 6c49e2c, mounted_branches() counts a mount point of its table alone, so on a pool of marked folders record_places()
	# and root_record_view() read "no record: no mounted disk of the pool" where the daemon reads the record (the VM test V-A4 of spec section
	# 9, tests/test_pool_writer.py, reads a version's record through them at each backup after its first: the suite's ground truth,
	# tests/version_view_ground_truth.py, reads the views of the versions before around each backup, and a first backup has none; V-A7's only
	# backup is a first, and V-A8's vault is on no pool). The oracle's own rule, as the daemon's: a branch is mounted where it is a mount
	# point of the table, or a folder carrying the marker (an entry .mergerfs.branch of any kind, here a file, a dangling symlink or a folder,
	# so a look that follows links or takes regular files alone fails it; or the attribute user.mergerfs.branch, any value) on a device other
	# than the root filesystem's (os.stat() stood in for, asserted reached, to give three of the folders a device of their own and one the
	# root's: a folder below a bind of one; [attribute] the marked folder answers a value and the emptied one an empty value, both counted).
	# A branch gone, and an unmarked folder off the root filesystem, are not mounted
	from tests.vault_oracle import mounted_branches
	marked, emptied, unmarked, on_the_root, mount_point, gone = (str(tmp_path / name) for name in ('marked', 'emptied', 'unmarked', 'on-the-root', 'disk', 'gone'))
	for folder in (marked, emptied, unmarked, on_the_root, mount_point):
		os.mkdir(folder)
	attributed = {os.path.realpath(folder) for folder in (marked, emptied, on_the_root)} if marker == 'attribute' else set()
	for folder in (marked, emptied, on_the_root):
		entry = os.path.join(folder, '.mergerfs.branch')
		if marker == 'file':
			write(entry, '')
		elif marker == 'dangling_link':
			os.symlink('gone', entry)
		elif marker == 'folder':
			os.mkdir(entry)
	real_stat, real_getxattr, asked = os.stat, os.getxattr, []
	root_device = real_stat('/').st_dev
	devices = {os.path.realpath(marked): root_device + 1, os.path.realpath(emptied): root_device + 1, os.path.realpath(unmarked): root_device + 1, os.path.realpath(on_the_root): root_device}
	def stat_of(path, *args, **kwargs):
		found = real_stat(path, *args, **kwargs)
		if isinstance(path, (str, bytes, os.PathLike)) and os.path.realpath(os.fsdecode(path)) in devices:
			asked.append(path)
			values = list(found)
			values[2] = devices[os.path.realpath(os.fsdecode(path))]
			return os.stat_result(values)
		return found
	def getxattr_of(path, name, *args, **kwargs):
		if os.fsdecode(name) == 'user.mergerfs.branch' and os.path.realpath(os.fsdecode(path)) in attributed:
			asked.append(path)
			# any value: one folder that counts as mounted answers a value, another an empty one (a truthiness check would drop it), and the
			# folder on the root's device answers one too, so the device alone leaves it out
			return b'' if os.path.realpath(os.fsdecode(path)) == os.path.realpath(emptied) else b'1'
		return real_getxattr(path, name, *args, **kwargs)
	monkeypatch.setattr(os, 'stat', stat_of)
	monkeypatch.setattr(os, 'getxattr', getxattr_of)
	table = [('/', 'ext4'), (os.path.realpath(mount_point), 'xfs')]
	assert mounted_branches([marked, emptied, unmarked, on_the_root, mount_point, gone], table) == [marked, emptied, mount_point]
	assert asked


# ---- round 0.56.1, spec section 6 [Q99 (a), chief's decision of 2026-12-15]: off a pool, TreeWriter.exchange_in() asks the batch's name rule
# (its vault_names, the batch's VaultNames) before its first act, of the name the rename writes (the last name of the path), so a held name the
# vault's rules now refuse stops the attempt with the plain line and that folder not renamed, where 0.56's refused rename and refused undo left
# the version before without that folder (route A of the held-name entry's clause). Route B (off a pool a cut between exchange_in()'s two renames, then the
# option turned on; on a pool a disk refusing the name where the create policy writes it) has no code (round 0.56.2, Q121 (a): a clause of the held-name entry), and route A on a pool is stopped by
# exchange_in()'s rename inside staging, before any rename into the version before (on a pool no RENAME_EXCHANGE is tried: the writer's
# two_renames starts as pooled; off a pool one on the version before's link comes first, which a filesystem with none refuses and changes
# nothing; round 0.56.2, spec section 10: the block after this one): the tests here pin, off a pool, what stays, and, on a pool, a delete past a fallen limit
# (test_on_a_pool_a_held_folder_past_a_fallen_limit_is_deleted). name_limited_vault() is set as the probe d61names-probe set it: windows (windows_names, turned on after the cut),
# writes_only, no_exchange (ntfs3 answers a RENAME_EXCHANGE with EINVAL, with and without the option, so the writer takes two renames) and
# rename_onto [EINVAL, EINVAL] (a rename onto the name refused, and the undo onto it refused too)


class Cut(BaseException):
	'''A kill at this point of a batch: nothing after it runs.'''


def held_below_p(job, fake_pool, vault, name, deeper=False) -> list:
	'''
	V0 of p/s, p/<name>/x and a.txt off a pool, on a vault typed ntfs3 with no RENAME_EXCHANGE (ntfs_typed(), vault's no_exchange), backed up
	with windows_names off (vault's windows off): name, a name of a class it reserves, is held once the option is on. deeper: p/<name>/q/y too,
	a folder below the held name. V0's names.
	'''
	ntfs_typed(job, fake_pool, vault, False)
	vault.no_exchange = True
	tree, expected = {'p/s': 's', f'p/{name}/x': 'x', 'a.txt': 'a'}, ['a.txt', 'p', 'p/s', f'p/{name}', f'p/{name}/x']
	if deeper:
		tree[f'p/{name}/q/y'] = 'y'
		expected += [f'p/{name}/q', f'p/{name}/q/y']
	seed_monitor(job, tree)
	shown_failure(run_backup, job)
	names = version_names(job, 0)
	assert names == sorted(expected)
	return names


def record_renames(monkeypatch) -> list:
	'''
	Every os.rename() and os.replace() made from now on in the test, as (source, dest), put in the list returned before the call, so a refused one
	is in it too, and then made as it was (name_limited_vault()'s refusals still apply): what an attempt tried to rename.
	'''
	seen = []
	for name in ('rename', 'replace'):
		def recorded(source, dest, *args, _real=getattr(os, name), **kwargs):
			seen.append((os.fspath(source), os.fspath(dest)))
			return _real(source, dest, *args, **kwargs)
		monkeypatch.setattr(os, name, recorded)
	return seen


def cut_after_unfold(job, monkeypatch, rel, *events) -> str:
	'''
	A batch of events (event, rel) cut right after TreeWriter.unfold() of rel returned, as a kill there leaves it: the version before holds rel as
	a real folder of forward links, and the tree stays with no change list, for the next attempt to carry on. The version before's folder.
	'''
	previous = committed_versions(job)[-1]
	unfolded, real_unfold = [], rv.TreeWriter.unfold
	def unfold(self, here):
		real_unfold(self, here)
		unfolded.append(here.rstrip('/'))
		if here.rstrip('/') == rel:
			raise Cut()
	with monkeypatch.context() as stand_in:
		stand_in.setattr(rv.TreeWriter, 'unfold', unfold)
		with pytest.raises(Cut):
			watched(job, *((event, os.path.join(job.monitor, path)) for event, path in events))
	kept = os.path.join(previous, rel)
	assert rel in unfolded and committed_versions(job) == [previous] and os.path.isdir(kept) and not os.path.islink(kept)
	return previous


def staged_links(job) -> list:
	'''The symlinks below the job vault's staging folder, as paths below it.'''
	staging = rv.staging_path(job.job_vault)
	return sorted(os.path.relpath(os.path.join(folder, name), staging) for folder, folders, files in os.walk(staging)
		for name in folders + files if os.path.islink(os.path.join(folder, name)))


@pytest.mark.parametrize('name', ['CON', 'a.'])
def test_route_a_stops_with_the_plain_line_before_any_rename(job, fake_pool, name_limited_vault, monkeypatch, capsys, name):
	# FAILS: on 0.56 (d61names-probe; V-Q86 on a real ntfs3 vault too) and on 9008bfd: the record of p's delete moves V0's link of p/<name> to staging,
	# its rename of the folder onto p/<name> is refused and so is the undo: the plain line, but V0/p/<name> gone, the link in staging.
	# Off a pool, on a vault typed ntfs3 with no RENAME_EXCHANGE, V0 holds p/s and p/<name>/x (a device name, and a name with a last dot), backed
	# up with windows_names off; a batch changing p/s is cut right after unfold('p') (V0's p a real folder of links s and <name>); the option on,
	# p deleted: the next attempt's record of p's delete asks the name rule before exchange_in()'s first rename, so it stops with the plain line
	# naming p/<name>, V0/p/<name> still the forward link, no link in staging, and no rename or replace (record_renames()) of the folder or of
	# its link: the stopped attempt's only one is the record of the sibling p/s, a staged hard link renamed onto V0/p/s, which reads the same,
	# before the stop or not as the listing of p has it (rename_onto's two refusals unspent); the option off again, the next attempt commits,
	# V0 whole and the newest version without p
	names = held_below_p(job, fake_pool, name_limited_vault, name)
	write(os.path.join(job.monitor, 'p', 's'), 's2')
	previous = cut_after_unfold(job, monkeypatch, 'p', ('modify', 'p/s'))
	kept = os.path.join(previous, 'p', name)
	link = os.readlink(kept)
	assert link.startswith('../../V1--') and link.endswith(f'/p/{name}'), link
	name_limited_vault.windows = name_limited_vault.writes_only = True
	name_limited_vault.rename_onto = [errno.EINVAL, errno.EINVAL]
	shutil.rmtree(os.path.join(job.monitor, 'p'))
	renames = record_renames(monkeypatch)
	stopped_with(job, capsys, f'p/{name}')
	# a rename of the held name's folder or of its link would land in staging (the link) or on V0/p/<name> (the folder)
	assert {os.path.relpath(dest, previous) for _, dest in renames} <= {'p/s'}, renames
	assert os.path.islink(kept) and os.readlink(kept) == link, 'the version before lost its link'
	assert staged_links(job) == []
	assert name_limited_vault.rename_onto == [errno.EINVAL, errno.EINVAL]
	assert version_names(job, 0) == names
	name_limited_vault.windows = False
	reason, out, _ = an_attempt(job, capsys)
	assert reason is None, out[-4000:]
	assert len(committed_versions(job)) == 2 and version_names(job, 0) == names and version_names(job, 1) == ['a.txt']


@pytest.mark.parametrize('name', ['CON', 'a.'])
def test_a_held_name_above_the_renamed_folder_is_not_asked(job, fake_pool, name_limited_vault, monkeypatch, capsys, name):
	# FAILS: on 8d5a20b, where exchange_in() asked the rule of the whole of rel: every attempt stopped with the plain line naming p/<name> (held_name_line() names the path down to the first refused part), though
	# nothing writes p/<name> (Task 11's review, F1); it commits on 0.56 and on 9008bfd. A rename writes only the last part of the path, as ntfs3
	# with windows_names refuses a name made (the stand-in's refusal() asks the path's last), and the folders above it are real in the version
	# before already. Off a pool, on a vault typed ntfs3 with no RENAME_EXCHANGE, V0 holds p/s, p/<name>/x and p/<name>/q/y, backed up with
	# windows_names off; a batch changing p/<name>/x is cut right after unfold('p/<name>') (V0's p and p/<name> real folders, p/<name>/q a
	# link); the option on, rename_onto set as route A's, p deleted: the next attempt's record of p's entries renames the folder of q in onto
	# p/<name>/q, a name the vault takes, whatever the name above it: it commits, V0 whole, the newest version without p, and no rename was
	# refused (rename_onto's two refusals unspent)
	names = held_below_p(job, fake_pool, name_limited_vault, name, deeper=True)
	write(os.path.join(job.monitor, 'p', name, 'x'), 'x2')
	previous = cut_after_unfold(job, monkeypatch, f'p/{name}', ('modify', f'p/{name}/x'))
	assert os.path.islink(os.path.join(previous, 'p', name, 'q'))
	name_limited_vault.windows = name_limited_vault.writes_only = True
	name_limited_vault.rename_onto = [errno.EINVAL, errno.EINVAL]
	shutil.rmtree(os.path.join(job.monitor, 'p'))
	renames = record_renames(monkeypatch)
	reason, out, _ = an_attempt(job, capsys)
	assert reason is None, out[-4000:]
	assert os.path.normpath(os.path.join(previous, 'p', name, 'q')) in [os.path.normpath(dest) for _, dest in renames], renames
	assert name_limited_vault.rename_onto == [errno.EINVAL, errno.EINVAL] and refused_at(name_limited_vault, 'rename') == []
	assert len(committed_versions(job)) == 2 and version_names(job, 0) == names and version_names(job, 1) == ['a.txt']


def test_a_fresh_attempt_stops_at_the_staging_mkdir(job, fake_pool, name_limited_vault, capsys):
	# pin: as on 0.56 (d61names-probe's control): a fresh attempt writes the held name first, in staging, and is refused there, before any rename.
	# Off a pool, on a vault typed ntfs3 with no RENAME_EXCHANGE, V0 holds p/s and p/CON/x, backed up with windows_names off; the option on, with
	# no cut before, and an attempt whose batch of events deletes p: the record of p's delete, a keep on two renames, builds p in staging
	# (hard_link_tree()), whose mkdir of CON there is refused: the plain line names p/CON, no rename onto it is tried, and V0 stays whole. (The
	# start's comparison of the same delete stops a step earlier, at unfold()'s forward link of CON in staging, as it records p's entries one by
	# one: also in staging, before any rename, seen while this test was written)
	names = held_below_p(job, fake_pool, name_limited_vault, 'CON')
	name_limited_vault.windows = name_limited_vault.writes_only = True
	name_limited_vault.rename_onto = [errno.EINVAL, errno.EINVAL]
	def delete():
		shutil.rmtree(os.path.join(job.monitor, 'p'))
		return [('delete', 'p/')]
	stopped_with(job, capsys, 'p/CON', change=delete)
	made = refused_at(name_limited_vault, 'mkdir')
	assert len(made) == 1 and made[0].startswith(rv.STAGING_NAME + '/') and os.path.basename(made[0]) == 'CON', made
	assert name_limited_vault.rename_onto == [errno.EINVAL, errno.EINVAL] and refused_at(name_limited_vault, 'rename') == []
	assert version_names(job, 0) == names


def test_route_b_is_put_back_once_the_option_is_off(job, fake_pool, name_limited_vault, monkeypatch, capsys):
	# pin: route B (Q121 (a): no code, a clause of the held-name entry; on a pool test_route_b_on_a_pool_stops_with_the_plain_held_name_line), as
	# on 0.56 (d61names-probe; V-Q86 on a real ntfs3 vault too, and V-B5 in the test VM on 0.56.1's code). Off a pool, on a vault typed ntfs3 with no
	# RENAME_EXCHANGE, V0 holds p/s and p/CON/x, backed up with windows_names off; a batch changing p/CON/x is cut between exchange_in()'s two
	# renames at p/CON, the real ones (V0's link of p/CON moved to staging, the folder not in its place); the option on: two attempts each fail
	# with the plain line naming p/CON at the scan's put-back of that link, refused at the hard link from staging, and V0 reads without p/CON; the option off again, the next
	# attempt puts the link back and commits, V0 whole and the newest version holding the change
	names = held_below_p(job, fake_pool, name_limited_vault, 'CON')
	previous = committed_versions(job)[-1]
	kept, staging = os.path.join(previous, 'p', 'CON'), os.path.normpath(rv.staging_path(job.job_vault))
	real_rename, moved = os.rename, []
	def rename(source, dest, *args, **kwargs):
		real_rename(source, dest, *args, **kwargs)
		if os.path.normpath(os.fspath(source)) == kept and os.path.dirname(os.path.normpath(os.fspath(dest))) == staging:
			moved.append(os.fspath(dest))
			raise Cut()
	changed = os.path.join(job.monitor, 'p', 'CON', 'x')
	write(changed, 'x2')
	with monkeypatch.context() as stand_in:
		stand_in.setattr(os, 'rename', rename)
		with pytest.raises(Cut):
			watched(job, ('modify', changed))
	assert len(moved) == 1 and os.path.islink(moved[0]) and not os.path.lexists(kept)
	# the ground truth's lines of the cut batch: V0's p/CON and what is below it read as nothing after it, and p only its mtime moved (by the
	# first rename; exchange_in() gives it back once the folder is in). Looked at and taken out: any later line still fails the test
	if view_truth.ENABLED:
		name = os.path.basename(previous)
		lost = [line for line in view_truth.WRONG if line.startswith((f"{name}:'p/CON': ", f"{name}:'p/CON/"))]
		bumped = [line for line in view_truth.WRONG if line.startswith(f"{name}:'p': ")]
		def timeless(view):
			head, _, tail = view.partition('mtime_ns=')
			return head + tail.partition(',')[2]
		was, _, now = ''.join(bumped).partition(': read ')[2].partition(' before the batch, ')
		assert lost and all(line.endswith(' None after it') for line in lost) and len(bumped) == 1 and timeless(was) == timeless(now.removesuffix(' after it'))
		assert len(lost) + len(bumped) == len(view_truth.WRONG), '\n'.join(rv.shown(line) for line in view_truth.WRONG)
		view_truth.WRONG.clear()
	name_limited_vault.windows = name_limited_vault.writes_only = True
	for _ in range(2):
		stopped_with(job, capsys, 'p/CON')
		assert not os.path.lexists(kept) and 'p/CON' not in version_names(job, 0)
	assert [os.path.relpath(path, os.path.basename(previous)) for path in refused_at(name_limited_vault, 'link')] == ['p/CON'] * 2
	# history and restore warn of the cut meanwhile (the held-name entry's route B clause says so; asserted here is the check they share, cut_backup_problems(), not their stderr or exit code)
	assert rv.cut_backup_problems(job.job_vault, rv.list_versions(job.job_vault))
	name_limited_vault.windows = False
	reason, out, _ = an_attempt(job, capsys)
	assert reason is None, out[-4000:]
	versions = committed_versions(job)
	assert len(versions) == 2 and version_names(job, 0) == names and read(os.path.join(versions[-1], 'p', 'CON', 'x')) == 'x2'


def test_on_a_pool_a_held_folder_past_a_fallen_limit_is_deleted(job, fake_pool, name_limited_vault, monkeypatch, capsys):
	# pin: as on 0.56 (spec section 6: exchange_in()'s question is asked off a pool only; asked here, refused() would refuse the name by the
	# pool's fallen limit, where a held name a delete renames stays on the disk that holds it, and fail every attempt). On a pool of two xfs
	# disks reporting and taking names of 200 bytes, V0 holds q/s and q/<120 bytes>/x beside a.txt; a batch changing q/s is cut right after
	# unfold('q') (V0's q a real folder of links); the pool's limit then falls to 100 (reported and refused past 100, writes_only: a shorter
	# disk joined it); the 120-byte folder deleted: the next attempt's record of it renames it into V0 through the pool (exchange_in() of
	# q/<120 bytes>, on the pooled writer; from round 0.56.2, spec section 10, first onto its own name inside staging, which the stand-in lets
	# through as the disk holding the folder takes the name) and the attempt commits, V0 whole, the newest version holding q/s's change and not
	# the folder
	pool_of_types(job, fake_pool, name_limited_vault, 'xfs', 'xfs')
	name_limited_vault.reported = name_limited_vault.refuse_over = 200
	long = 'g' * 120
	seed_monitor(job, {'q/s': 's', f'q/{long}/x': 'x', 'a.txt': 'a'})
	shown_failure(run_backup, job)
	names = version_names(job, 0)
	assert f'q/{long}' in names
	write(os.path.join(job.monitor, 'q', 's'), 's2')
	cut_after_unfold(job, monkeypatch, 'q', ('modify', 'q/s'))
	name_limited_vault.reported = name_limited_vault.refuse_over = 100
	name_limited_vault.writes_only = True
	shutil.rmtree(os.path.join(job.monitor, 'q', long))
	exchanged, real_exchange_in = [], rv.TreeWriter.exchange_in
	def exchange_in(self, rel, st, holder):
		exchanged.append((rel, self.pooled))
		return real_exchange_in(self, rel, st, holder)
	monkeypatch.setattr(rv.TreeWriter, 'exchange_in', exchange_in)
	reason, out, _ = an_attempt(job, capsys)
	assert reason is None, out[-4000:]
	assert (f'q/{long}', True) in exchanged, exchanged
	versions = committed_versions(job)
	assert len(versions) == 2 and version_names(job, 0) == names and f'q/{long}' not in version_names(job, 1)
	assert read(os.path.join(versions[-1], 'q', 's')) == 's2'


# ---- round 0.56.2, spec section 10 [Q121 (a), chief's decision of 2026-12-17; prototype R, as VM probe V-B2 answered (i)]: on a mergerfs pool
# TreeWriter.exchange_in() first renames the folder it takes into the version before onto its own name inside staging (<staging>/<6 hex>/<the
# last name of rel>) and looks at the old name after it, so a disk holding a part of the folder that refuses the name refuses it there, where
# nothing of the version before has moved: route A on a pool (the held name's parent already real in the version before, the name since
# refused by a disk) stops with the plain held-name line, or with a line of its own where one disk took the name and another kept its part,
# the version before whole. Route B (a cut between the two renames, the name refused before the next start) has no code: a clause of the
# held-name entry, whose stop on a pool the last test pins. The stand-in pool is one folder with refusals by call and name (name_limited_vault()):
# it shows the order of acts; what mergerfs answers is the VM's (tests/test_pool_writer.py, V-B2's shapes, V-B5 and V-B6)


def cut_below_p_on_a_pool(job, fake_pool, vault, monkeypatch, name) -> tuple:
	'''
	Route A's state on a fake pool (design check B's probes A1 and A2): V0 of p/s, p/<name> and a.txt on a pool of two xfs disks, backed up
	while the stand-in refuses nothing (on a pool a name that is not UTF-8 is left out while an ntfs3 disk is listed, and no class is asked
	there, Q65 (a)); a batch changing p/s cut right after unfold('p'), so V0's p is a real folder of links; then the first disk mounted again as
	ntfs3, the create policy ff, vault's writes_only on and name refused (not_utf8 EINVAL, ntfs3's answer, for a name that is not UTF-8; windows,
	as windows_names turned on, for another), rename_onto [EINVAL, EINVAL] (a rename onto the name refused, and on 0.56.1 its undo too), and p
	deleted from the monitored tree. p/<name> holds x where the name is UTF-8, so its delete's record of p/<name>/x unfolds p/<name>, whose
	exchange_in() is unfold()'s; where it is not, p/<name> is empty, so its delete records the folder itself (hard_link_tree(), then record()'s
	exchange_in()): with x in it, unfold()'s forward link of x would hold the name in its text, which ntfs3 refuses in staging before any
	rename (the stand-in's not_utf8, as for test_unfolds_link_names_the_held_entry's 'link'; seen while this test was written, on 0.56.1 too).
	(V0's names, V0's folder, the text of V0's link of p/<name>.)
	'''
	disks = pool_of_types(job, fake_pool, vault, 'xfs', 'xfs')
	if is_utf8(os.fsencode(name)):
		seed_monitor(job, {'p/s': 's', f'p/{name}/x': 'x', 'a.txt': 'a'})
	else:
		os.makedirs(os.path.join(job.monitor, 'p', name))
		seed_monitor(job, {'p/s': 's', 'a.txt': 'a'})
	shown_failure(run_backup, job)
	names = version_names(job, 0)
	assert f'p/{name}' in names
	write(os.path.join(job.monitor, 'p', 's'), 's2')
	previous = cut_after_unfold(job, monkeypatch, 'p', ('modify', 'p/s'))
	link = os.readlink(os.path.join(previous, 'p', name))
	retyped(fake_pool, vault, disks[0], 'ntfs3')
	fake_pool.set_option(job.vault, 'category.create', 'ff')
	vault.writes_only = True
	if is_utf8(os.fsencode(name)):
		vault.windows = True
	else:
		vault.not_utf8 = errno.EINVAL
	vault.rename_onto = [errno.EINVAL, errno.EINVAL]
	shutil.rmtree(os.path.join(job.monitor, 'p'))
	return names, previous, link


def moved_links(job) -> list:
	'''
	The symlinks at the top of the job vault's staging folder, by name: a link exchange_in() moved out of the version before, or a link of the
	tree that record() kept there (keep_entry() hard links a tree symlink into staging's top, until its rename into the version before); the
	forward links of a folder an unfold built there, a leftover of a failed attempt, are below it, and a skeleton, a folder, is no link.
	'''
	staging = rv.staging_path(job.job_vault)
	return sorted(name for name in os.listdir(staging) if os.path.islink(os.path.join(staging, name))) if os.path.isdir(staging) else []


def cut_between_the_two_renames(job, monkeypatch, rel, changed) -> tuple:
	'''
	A batch of changed's modify (a rel) cut between exchange_in()'s two renames at rel, the real ones (design check B's probe B1, as VM probe
	V-B5 cut it): an os.rename stand-in that makes the rename of the newest version's link of rel into staging, then raises Cut, so that link is
	in staging and the folder not in its place. The suite's ground truth's lines of the cut batch, the version before's rel and what is below it
	read as nothing after it and its parent's mtime moved by that rename (the state the caller is about), are taken out once looked at: any
	other line, or a later one, still fails the test. (The version before's folder, the link's staged path.)
	'''
	previous = committed_versions(job)[-1]
	kept, staging = os.path.join(previous, rel), os.path.normpath(rv.staging_path(job.job_vault))
	real_rename, moved = os.rename, []
	def rename(source, dest, *args, **kwargs):
		real_rename(source, dest, *args, **kwargs)
		if os.path.normpath(os.fspath(source)) == kept and os.path.dirname(os.path.normpath(os.fspath(dest))) == staging:
			moved.append(os.fspath(dest))
			raise Cut()
	with monkeypatch.context() as stand_in:
		stand_in.setattr(os, 'rename', rename)
		with pytest.raises(Cut):
			watched(job, ('modify', os.path.join(job.monitor, changed)))
	assert len(moved) == 1 and os.path.islink(moved[0]) and not os.path.lexists(kept)
	if view_truth.ENABLED:
		# the ground truth's lines of the cut batch, as test_route_b_is_put_back_once_the_option_is_off() reads them: rel and what is below it
		# read as nothing after it, and its parent only its mtime moved (by the link's rename into staging; exchange_in() gives it back once the
		# folder is in). Looked at and taken out: any other line, or a later one, still fails the test
		name = os.path.basename(previous)
		lost = [line for line in view_truth.WRONG if line.startswith((f'{name}:{rel!r}: ', f"{name}:'{rel}/"))]
		bumped = [line for line in view_truth.WRONG if line.startswith(f'{name}:{os.path.dirname(rel)!r}: ')]
		def timeless(view):
			head, _, tail = view.partition('mtime_ns=')
			return head + tail.partition(',')[2]
		was, _, now = ''.join(bumped).partition(': read ')[2].partition(' before the batch, ')
		assert lost and all(line.endswith(' None after it') for line in lost), [rv.shown(line) for line in view_truth.WRONG]
		assert len(bumped) == 1 and timeless(was) == timeless(now.removesuffix(' after it')), [rv.shown(line) for line in view_truth.WRONG]
		assert len(lost) + len(bumped) == len(view_truth.WRONG), [rv.shown(line) for line in view_truth.WRONG]
	view_truth.WRONG.clear()
	return previous, moved[0]


def refused_in_staging(vault, name) -> bool:
	'''Whether the one rename name_limited_vault() refused was onto name inside staging, <staging>/<6 hex>/<name>, and none was onto a version's.'''
	refused = refused_at(vault, 'rename')
	return len(refused) == 1 and refused[0].split('/')[0] == rv.STAGING_NAME and refused[0].count('/') == 2 and os.path.basename(refused[0]) == name


@pytest.mark.parametrize('name', [pytest.param(HELD_FOLDER, id='not_utf_8'), 'CON', 'a.'])
def test_route_a_on_a_pool_keeps_the_version_before_whole(job, fake_pool, name_limited_vault, monkeypatch, capsys, name):
	# FAILS: 0.56.1 reads the version before without that folder (design check B's probes A1 and A2, run there): the record of p's delete
	# moves V0's link of p/<name> to staging, then the rename of the folder built in staging onto p/<name> is refused and so is its undo: the
	# plain line, but V0's p/<name> gone, its link in staging (the assertion on V0's link). Route A on a pool, cut_below_p_on_a_pool()'s state
	# (a name that is not UTF-8, by record()'s exchange; a device name and a name with a last dot, by unfold()'s): the next attempt's record of
	# p/<name> renames the folder built in
	# staging onto <wrapper>/<name> first, refused there, so it stops with the plain line naming p/<name>, one refusal spent, the refused
	# rename the one in staging; V0's link of p/<name> unchanged, no link in staging, V0 whole, no line of the ground truth. The refusal lifted
	# (the NTFS option turned off: the way out for CON and a., whose x sits on the refusing disk, where the later record of x still needs the
	# refused folder there, so listing a disk that takes the name first is no way out alone: for CON as V-B5 ran it, for a. the same shape,
	# reasoned; for the name that is not UTF-8, an empty folder with nothing below it, listing such a disk first would do too, reasoned), the
	# next attempt commits, V0 whole and the newest version without p
	names, previous, link = cut_below_p_on_a_pool(job, fake_pool, name_limited_vault, monkeypatch, name)
	kept = os.path.join(previous, 'p', name)
	stopped_with(job, capsys, f'p/{name}')
	assert os.path.islink(kept) and os.readlink(kept) == link, 'the version before lost its link'
	assert moved_links(job) == [] and version_names(job, 0) == names
	assert view_truth.WRONG == [], [rv.shown(line) for line in view_truth.WRONG]
	assert refused_in_staging(name_limited_vault, name), [(call, rv.shown(os.path.relpath(path, job.job_vault))) for call, path in name_limited_vault.refused]
	assert name_limited_vault.rename_onto == [errno.EINVAL]
	name_limited_vault.not_utf8, name_limited_vault.windows = None, False
	reason, out, _ = an_attempt(job, capsys)
	assert reason is None, out[-4000:]
	assert len(committed_versions(job)) == 2 and version_names(job, 0) == names and version_names(job, 1) == ['a.txt']


def renames_split_at(monkeypatch, staging, name) -> tuple:
	'''
	os.rename stood in for, wrapping the function current: every rename recorded, as (source, target) made absolute, before it is made; the
	first of a folder of staging (not a link) onto a target whose last name is name moves the folder, then its first entry by name back under
	the old name, in a folder made there, as mergerfs answers done where a disk holding a part refuses the name and keeps its part (VM probe
	V-B2's shape (ii)). (every rename, the one split, as lists.)
	'''
	real, renamed, split = os.rename, [], []
	def rename(source, target, *args, **kwargs):
		source_path, target_path = os.path.abspath(os.fsdecode(source)), os.path.abspath(os.fsdecode(target))
		splits = (not split and os.path.dirname(source_path) == staging and os.path.basename(target_path) == name and os.path.isdir(source_path)
			and not os.path.islink(source_path))
		renamed.append((source_path, target_path))
		real(source, target, *args, **kwargs)
		if splits:
			split.append((source_path, target_path))
			os.mkdir(source_path)
			first = sorted(os.listdir(target_path))[0]
			real(os.path.join(target_path, first), os.path.join(source_path, first))
	monkeypatch.setattr(os, 'rename', rename)
	return renamed, split


def version_folder(job, number) -> str:
	'''The path of the job's version folder of number, committed or not.'''
	return next(os.path.join(job.job_vault, name) for name in os.listdir(job.job_vault) if rv.vault_version_number(name) == number)


def test_a_pooled_exchange_whose_rename_into_staging_leaves_the_folder_behind_stops_before_the_version_before(job, fake_pool, monkeypatch):
	# FAILS: on 0.56.1 the first rename of the folder built in staging is the one onto V0's d, after V0's link of d left for staging: the part
	# left behind is found by the look after that rename, which moves what reached d to staging and the link back, with its own line (a disk of
	# the pool left part of <staging>/<6 hex> behind when it was renamed onto <V0>/d ...), so the version before was touched (the assertion on the
	# line, then on V0's renames). On a pool (two disks, the stand-in's), V0 of d/a.txt, d/b.txt and top.txt; a change of d/a.txt records d in
	# V0 (unfold()), whose folder built in staging exchange_in() renames onto d inside staging first, and an os.rename stand-in answers that
	# rename done while leaving the folder's first entry under the staged name (renames_split_at(), asserted reached): the look after it finds
	# the part, and the attempt fails with the new line naming d; no rename was made of anything in V0 (the hand-over's renames of V0's own
	# folder aside) and V0's link of d is unchanged. The stand-in gone, the next attempt commits, V0 whole and the change in V1
	fake_pool.add(job.vault, ['a', 'b'])
	seed_monitor(job, {'d/a.txt': 'a', 'd/b.txt': 'b', 'top.txt': 't'})
	shown_failure(run_backup, job)
	names = version_names(job, 0)
	previous = os.path.abspath(committed_versions(job)[-1])
	write(os.path.join(job.monitor, 'd', 'a.txt'), 'a1')
	with monkeypatch.context() as stand_in:
		renamed, split = renames_split_at(stand_in, os.path.abspath(rv.staging_path(job.job_vault)), 'd')
		with pytest.raises(rv.JobFailure) as failure:
			watched(job, ('modify', os.path.join(job.monitor, 'd', 'a.txt')))
	assert len(split) == 1
	assert failure.value.reason == ('a disk of the pool refused the name of d when its folder was renamed onto it in staging (or is read-only): the '
		f'version before is as it was; where the disk refused a name a version holds from before, docs/limitations.md, "{rv.HELD_NAME_LIMITATION}", gives the way out')
	assert [pair for pair in renamed if any(path.startswith(previous + '/') for path in pair)] == []
	assert os.readlink(os.path.join(previous, 'd')) == rv.forward_text('d', os.path.basename(version_folder(job, 1)))
	versions = run_backup(job)
	assert len(versions) == 2 and version_names(job, 0) == names and read(os.path.join(versions[-1], 'd', 'a.txt')) == 'a1'


def test_the_wrappers_rmdir_that_fails_lets_the_attempt_go_on(job, fake_pool, monkeypatch):
	# FAILS: 0.56.1 makes no folder in staging around the folder it takes into the version before, so no rmdir of one is reached (the assertion
	# on the stand-in). On a pool (two disks, the stand-in's), V0 of d/a.txt and top.txt; a change of d/a.txt records d in V0 (unfold()), whose
	# exchange_in() renames the folder built in staging onto d inside a folder of its own there first, and removes that folder once d is in
	# place: its rmdir stood in for to fail (EBUSY; any error): the batch commits all the same, V0 whole, the empty folder left in staging, and
	# the next scan removes it (empty_staging())
	fake_pool.add(job.vault, ['a', 'b'])
	seed_monitor(job, {'d/a.txt': 'a', 'top.txt': 't'})
	shown_failure(run_backup, job)
	names = version_names(job, 0)
	staging = os.path.abspath(rv.staging_path(job.job_vault))
	write(os.path.join(job.monitor, 'd', 'a.txt'), 'a1')
	real_rmdir, refused = os.rmdir, []
	def rmdir(path, *args, **kwargs):
		if not isinstance(path, int) and kwargs.get('dir_fd') is None and os.path.dirname(os.path.abspath(os.fsdecode(path))) == staging:
			refused.append(os.path.abspath(os.fsdecode(path)))
			raise OSError(errno.EBUSY, os.strerror(errno.EBUSY), path)
		return real_rmdir(path, *args, **kwargs)
	with monkeypatch.context() as stand_in:
		stand_in.setattr(os, 'rmdir', rmdir)
		versions = watched(job, ('modify', os.path.join(job.monitor, 'd', 'a.txt')))
	assert len(refused) == 1 and os.path.isdir(refused[0]) and os.listdir(refused[0]) == [], refused
	assert len(versions) == 2 and version_names(job, 0) == names and read(os.path.join(versions[-1], 'd', 'a.txt')) == 'a1'
	rv.get_vault_info(job.job_vault)
	assert not os.path.lexists(refused[0]) and os.listdir(staging) == []


def test_a_held_name_error_of_the_rename_into_staging_names_rel(job, fake_pool, name_limited_vault, monkeypatch, capsys):
	# FAILS: on 0.56.1 the refused rename is the one onto V0's q/<120 bytes>, after V0's link of it left for staging (its undo let through), not
	# one in staging (the assertion on the refused rename's place). The fallen-limit pin's state (test_on_a_pool_a_held_folder_past_a_fallen_
	# limit_is_deleted: a pool whose limit fell to 100 bytes, V0's q real after a cut, its 120-byte folder deleted), with the rename onto the
	# 120-byte name refused once (rename_onto [ENAMETOOLONG], as a disk of shorter names holding the whole folder answers, VM probe V-B2 (iii)):
	# the rename into staging raises with its own second file name, the staged <wrapper>/<120 bytes>, which exchange_in() replaces with V0's
	# place of it, so the plain line names q/<120 bytes> (File name too long), not the staged path; the refused rename is the one in staging,
	# V0's link unchanged; the next attempt, the refusal spent, commits as the pin does
	pool_of_types(job, fake_pool, name_limited_vault, 'xfs', 'xfs')
	name_limited_vault.reported = name_limited_vault.refuse_over = 200
	long = 'g' * 120
	seed_monitor(job, {'q/s': 's', f'q/{long}/x': 'x', 'a.txt': 'a'})
	shown_failure(run_backup, job)
	names = version_names(job, 0)
	write(os.path.join(job.monitor, 'q', 's'), 's2')
	previous = cut_after_unfold(job, monkeypatch, 'q', ('modify', 'q/s'))
	kept = os.path.join(previous, 'q', long)
	link = os.readlink(kept)
	name_limited_vault.reported = name_limited_vault.refuse_over = 100
	name_limited_vault.writes_only = True
	name_limited_vault.rename_onto = [errno.ENAMETOOLONG]
	shutil.rmtree(os.path.join(job.monitor, 'q', long))
	stopped_with(job, capsys, f'q/{long}', os.strerror(errno.ENAMETOOLONG))
	assert refused_in_staging(name_limited_vault, long), refused_at(name_limited_vault, 'rename')
	assert name_limited_vault.rename_onto == [] and os.readlink(kept) == link and moved_links(job) == [] and version_names(job, 0) == names
	reason, out, _ = an_attempt(job, capsys)
	assert reason is None, out[-4000:]
	assert len(committed_versions(job)) == 2 and version_names(job, 0) == names and f'q/{long}' not in version_names(job, 1)


def test_route_b_on_a_pool_stops_with_the_plain_held_name_line(job, fake_pool, name_limited_vault, monkeypatch, capsys):
	# pin: as on 0.56.1 (design check B's probe B1, run there and on prototype R): route B on a pool, which no order of acts can close without
	# RENAME_EXCHANGE (Q121 (a): no code, a clause of the held-name entry). On a stand-in pool of an xfs and an ntfs3 disk, V0 of p/s, p/CON/x and
	# a.txt; a batch changing p/CON/x cut between exchange_in()'s two renames at p/CON, the real ones (V0's link of p/CON moved to staging, the
	# folder not in its place; from round 0.56.2 the folder is already in its folder of its own in staging); windows_names on (windows,
	# writes_only), and the link made in staging lying on a disk that refuses the name (link_reserved): two attempts each fail with the plain line
	# naming p/CON at the scan's put-back of that link, its hard link refused, V0 reads without p/CON,
	# and history and restore warn of the cut (the check they share, cut_backup_problems(), asserted, not their stderr or exit code); where that link lies on a disk that takes the name, the next attempt puts the
	# link back and commits, the option still on, V0 whole and the newest version holding the change
	vault = name_limited_vault
	pool_of_types(job, fake_pool, vault, 'xfs', 'ntfs3')
	vault.reported = vault.refuse_over = 200
	seed_monitor(job, {'p/s': 's', 'p/CON/x': 'x', 'a.txt': 'a'})
	shown_failure(run_backup, job)
	names = version_names(job, 0)
	write(os.path.join(job.monitor, 'p', 'CON', 'x'), 'x2')
	previous, _ = cut_between_the_two_renames(job, monkeypatch, 'p/CON', 'p/CON/x')
	kept = os.path.join(previous, 'p', 'CON')
	vault.windows = vault.writes_only = vault.link_reserved = True
	for _ in range(2):
		stopped_with(job, capsys, 'p/CON')
		assert not os.path.lexists(kept) and 'p/CON' not in version_names(job, 0)
	assert [os.path.relpath(path, os.path.basename(previous)) for path in refused_at(vault, 'link')] == ['p/CON'] * 2
	assert rv.cut_backup_problems(job.job_vault, rv.list_versions(job.job_vault))
	vault.link_reserved = False
	reason, out, _ = an_attempt(job, capsys)
	assert reason is None, out[-4000:]
	versions = committed_versions(job)
	assert len(versions) == 2 and version_names(job, 0) == names and read(os.path.join(versions[-1], 'p', 'CON', 'x')) == 'x2'


# ---- round 0.56.1, spec section 3, the name rule (the user's answers of 2026-12-15: Q102 (a), Q98 (a)): on a vault the mount table types ntfs3,
# whatever its options, and on a mergerfs pool with an ntfs3 disk at the job vault's place, a name holding a backslash is left out with a line of
# its own (BACKSLASH_LINE, ending BACKSLASH_END), a folder with all under it, once every other rule of its part let it through (off a pool after
# the class probes, so windows_names keeps "(Invalid argument)"), judged by the type with no write: ntfs3 stores such a name, but reads a
# backslash in the vault's own links back as a slash (V-R1), so a version would not read as it was backed up. One a version already holds is
# kept, its changes left out with the line, the job going on; its delete and its rename to a name with no backslash are backed up (Q98 (a))


def backslash_lines(capsys, vault) -> dict:
	'''
	not_backed_up_in() of what was logged since the last read, each line's whole rest (its cause and its end, where name_lines() keeps the cause
	alone), after name_lines()'s checks made on the same text and on vault (name_limited_vault()'s): no traceback, no UNREADABLE line, no
	"cannot look at" line, no write the vault refused and no probe folder left; and one more, no held name's line (cannot write <entry> anew:
	...), as the job goes on [Q98].
	'''
	out = capsys.readouterr()
	text = out.out + out.err
	assert 'Traceback' not in text and 'UNREADABLE' not in text and 'cannot look at' not in text.lower() and ' anew: ' not in text, rv.shown(text)
	assert writes_refused(vault) == [] and probe_folders_left(vault) == []
	return not_backed_up_in(text)


def read_slashed(versions) -> None:
	'''
	[Q98] The ground truth's line of the batch that made versions[-1] (tests/version_view_ground_truth.py): the version before it, versions[-2],
	reads a\\b as the slashed path, a link to a/b in the newest version, where it read the entry itself before the batch, as the hand-over's
	forward link of a\\b reads back slashed (the known limitation of docs/limitations.md, "On an ntfs3 vault, or a pool with an ntfs3 disk at
	its place, a name holding a backslash that a version already holds keeps its last copy, and the versions before read it slashed"). It
	is the batch's only line; looked at, it is taken out of WRONG.
	'''
	previous, newest = (os.path.basename(path) for path in versions[-2:])
	rel = 'a\\b'
	wrong = list(view_truth.WRONG)
	assert len(wrong) == 1 and wrong[0].startswith(f'{previous}:{rel!r}: ') and f"kind='l', data='../{newest}/a/b'" in wrong[0], [rv.shown(line) for line in wrong]
	view_truth.WRONG.clear()


def read_slashed_folder(versions) -> None:
	'''
	[Q98] read_slashed() for a held folder d\\e holding d\\e/x, the folder's forward link read back slashed: the ground truth's two lines of the
	batch that made versions[-1], the version before it, versions[-2], reading d\\e as a link to d/e in the newest version where it read the
	folder before the batch, and d\\e/x, below that link, as nothing. Looked at, they are taken out of WRONG.
	'''
	previous, newest = (os.path.basename(path) for path in versions[-2:])
	folder, below = 'd\\e', 'd\\e/x'
	wrong = list(view_truth.WRONG)
	assert len(wrong) == 2, [rv.shown(line) for line in wrong]
	assert wrong[0].startswith(f'{previous}:{folder!r}: ') and f"kind='l', data='../{newest}/d/e'" in wrong[0], [rv.shown(line) for line in wrong]
	assert wrong[1].startswith(f'{previous}:{below!r}: ') and wrong[1].endswith(' before the batch, None after it'), [rv.shown(line) for line in wrong]
	view_truth.WRONG.clear()


def test_a_backslash_name_on_an_ntfs3_vault_is_left_out_with_its_line(job, fake_pool, name_limited_vault, capsys):
	# FAILS: 0.56 backs a\b and d\e/f up, with no line (round 0.56's VM red R1, here by the type alone). Typed ntfs3, windows off (ntfs3's
	# default): V0 of a\b, d\e/f and ok holds ok alone; two lines, a\b's and the folder d\e's, each BACKSLASH_LINE, each line's end BACKSLASH_END;
	# probes == ['a\\b'] (the backslash's class asked once and taken: the backslash step comes after it). A batch changing a\b and ok: ok's change
	# committed, a\b's line again, no version holds a\b. The ends are read here, by backslash_lines(), which makes name_lines()'s other checks on
	# the same text and the vault by hand (name_lines() keeps only the cause, and consumes capsys)
	ntfs_typed(job, fake_pool, name_limited_vault, False)
	seed_monitor(job, {'a\\b': 'a', 'd\\e/f': 'f', 'ok': 'ok'})
	a_b, d_e, ok = in_monitor(job, 'a\\b', 'd\\e', 'ok')
	whole = f'{BACKSLASH_LINE}; {BACKSLASH_END}'
	capsys.readouterr()
	shown_failure(run_backup, job)
	assert version_names(job, 0) == ['ok']
	assert backslash_lines(capsys, name_limited_vault) == {rv.shown(a_b): [whole], rv.shown(d_e): [whole]}
	assert probes(name_limited_vault) == ['a\\b']
	write(a_b, 'a2')
	write(ok, 'ok2')
	versions = shown_failure(watched, job, ('modify', a_b), ('modify', ok))
	assert len(versions) == 2 and version_names(job, 1) == ['ok'] and version_names(job, 0) == ['ok'] and read(os.path.join(versions[-1], 'ok')) == 'ok2'
	assert backslash_lines(capsys, name_limited_vault) == {rv.shown(a_b): [whole]}
	assert probes(name_limited_vault) == ['a\\b']


@pytest.mark.parametrize('typed', ['fuseblk', 'xfs'])
def test_a_backslash_name_on_a_vault_that_keeps_it_is_backed_up(job, fake_pool, name_limited_vault, capsys, typed):
	# pin: passes on 0.56 but for the name probed (a:b there, where the backslash was of the characters' class). ntfs-3g (fuseblk) keeps a
	# link's text (V-R1), and an xfs vault every text: V0 of a\b, d\e/f and ok holds all three, with no line; [fuseblk] the backslash's class
	# asked once and taken; [xfs] nothing asked
	fake_pool.add_mount(job.vault, typed)
	seed_monitor(job, {'a\\b': 'a', 'd\\e/f': 'f', 'ok': 'ok'})
	capsys.readouterr()
	shown_failure(run_backup, job)
	assert version_names(job, 0) == sorted(['a\\b', 'd\\e', 'd\\e/f', 'ok']) and name_lines(capsys, name_limited_vault) == {}
	assert probes(name_limited_vault) == (['a\\b'] if typed == 'fuseblk' else [])


def test_with_windows_names_a_backslash_name_keeps_the_invalid_argument_line(job, fake_pool, name_limited_vault, capsys):
	# pin: passes on 0.56 but for the name probed (a:b there, where the backslash was of the characters' class). Typed ntfs3, the stand-in's
	# windows on (windows_names): a\b is left out with the class probe's answer, cannot_store_line(EINVAL), not BACKSLASH_LINE, as the
	# backslash step comes after the class probes; ok backed up; the class asked once
	ntfs_typed(job, fake_pool, name_limited_vault, True)
	seed_monitor(job, {'a\\b': 'a', 'ok': 'ok'})
	capsys.readouterr()
	shown_failure(run_backup, job)
	assert version_names(job, 0) == ['ok']
	assert name_lines(capsys, name_limited_vault) == lines_of(*in_monitor(job, 'a\\b'), cause=cannot_store_line(errno.EINVAL))
	assert probes(name_limited_vault) == ['a\\b']


@pytest.mark.parametrize('removal', ['deleted', 'renamed_out', 'renamed_to_a_backslash'])
def test_a_backslash_name_a_version_holds_is_kept_until_its_delete_or_rename(job, fake_pool, name_limited_vault, capsys, removal):
	# FAILS: [each] at its first batch: 0.56 backs a\b's change up, with no line. Review Focus 6 (the rename reference line 76 gives as the way out,
	# beside the delete). V0 of a\b and ok on a vault typed xfs, then typed ntfs3 (retyped()) with readlink_slashes on (the hand-over's forward
	# link of a\b reads back slashed, as on ntfs3). A batch changing a\b and ok: ok's change committed, a\b's left out with BACKSLASH_LINE, the
	# newest version's a\b V0's bytes, no traceback and no held name's line (the job goes on). Then [deleted] its delete: committed, the newest
	# version without a\b, no line; [renamed_out] mv a\b ab: committed, the newest version holding ab with the monitored bytes and no a\b, no
	# line; [renamed_to_a_backslash] mv a\b c\d (chief's decision of 2026-12-15, the plan's Calls to confirm 35 (a)): committed, the newest version
	# under neither name, the source's removal backed up and c\d left out with its line. After each batch the version before reads a\b as the
	# slashed path (read_slashed(): the ground truth's one line, the known limitation). Every batch runs through watched(), the daemon's door:
	# only there are the places the batch touched verified, which is what compares ab with the monitored file and copies its bytes (the rename
	# alone keeps V0's)
	fake_pool.add_mount(job.vault, 'xfs')
	seed_monitor(job, {'a\\b': 'v0', 'ok': 'ok'})
	a_b, ab, c_d, ok = in_monitor(job, 'a\\b', 'ab', 'c\\d', 'ok')
	shown_failure(run_backup, job)
	assert version_names(job, 0) == ['a\\b', 'ok']
	retyped(fake_pool, name_limited_vault, job.vault, 'ntfs3')
	name_limited_vault.readlink_slashes = True
	capsys.readouterr()
	write(a_b, 'v1')
	write(ok, 'ok2')
	versions = shown_failure(watched, job, ('modify', a_b), ('modify', ok))
	assert len(versions) == 2 and read(os.path.join(versions[-1], 'ok')) == 'ok2' and read(os.path.join(versions[-1], 'a\\b')) == 'v0'
	assert backslash_lines(capsys, name_limited_vault) == {rv.shown(a_b): [f'{BACKSLASH_LINE}; {BACKSLASH_END}']}
	read_slashed(versions)
	lines = {}
	if removal == 'deleted':
		os.remove(a_b)
		versions = shown_failure(watched, job, ('delete', a_b))
		assert len(versions) == 3 and version_names(job, 2) == ['ok']
	elif removal == 'renamed_out':
		os.rename(a_b, ab)
		versions = shown_failure(watched, job, ('move', ab, a_b))
		assert len(versions) == 3 and version_names(job, 2) == ['ab', 'ok'] and read(os.path.join(versions[-1], 'ab')) == 'v1'
	else:
		os.rename(a_b, c_d)
		versions = shown_failure(watched, job, ('move', c_d, a_b))
		assert len(versions) == 3 and version_names(job, 2) == ['ok']
		lines = {rv.shown(c_d): [f'{BACKSLASH_LINE}; {BACKSLASH_END}']}
	assert backslash_lines(capsys, name_limited_vault) == lines
	read_slashed(versions)


def test_on_a_pool_with_an_ntfs3_disk_a_backslash_name_is_left_out_naming_it(job, fake_pool, name_limited_vault, rule_reads, capsys):
	# FAILS: 0.56 backs a\b up, with no line. A fake pool of an xfs disk and an ntfs3 one (pool_of_types()): V0 of a\b and ok holds ok alone,
	# a\b's line BACKSLASH_LINE naming the ntfs3 disk; nothing probed, nothing written on a disk, and the rule reads no mount table of its own
	# (rule_reads(), which was reached: do_backup() reads the batch's table), as slashes comes from the batch's table
	disks = pool_of_types(job, fake_pool, name_limited_vault, 'xfs', 'ntfs3')
	seed_monitor(job, {'a\\b': 'a', 'ok': 'ok'})
	capsys.readouterr()
	shown_failure(run_backup, job)
	assert version_names(job, 0) == ['ok']
	assert name_lines(capsys, name_limited_vault) == lines_of(*in_monitor(job, 'a\\b'), cause=f"{BACKSLASH_LINE}, on the pool's disk {disks[1]}")
	assert probes(name_limited_vault) == [] and disk_writes(name_limited_vault, disks) == []
	assert rule_reads.all > 0 and rule_reads == []


def test_a_long_backslash_name_the_vault_takes_when_asked_is_left_out_all_the_same(job, fake_pool, name_limited_vault, capsys):
	# FAILS: 0.56 backs the name up, with no line. The fixture's reported 100, so the threshold is 100 (the monitored tree is a real folder, and the
	# container holds no name past 255 bytes), and refuse_over 765, so the vault, asked, takes what it is asked, as ntfs3 takes CJK names of up to
	# 765 bytes (the probe's own create is of a name within the real filesystem's 255); typed ntfs3 off a pool, so a part past 100 bytes is
	# asked of the vault: V0 of the name, 40 CJK characters and a backslash (121 bytes), and ok holds ok alone, the name left out with
	# BACKSLASH_LINE, and the vault asked once, of that name (taken, and then refused: the backslash step follows the vault's answer None too, the
	# loop's second point of a part let through; no class probe, the part being past the threshold)
	name_limited_vault.refuse_over = 765
	ntfs_typed(job, fake_pool, name_limited_vault, False)
	name = '中' * 40 + '\\'
	assert len(os.fsencode(name)) == 121
	seed_monitor(job, {name: 'x', 'ok': 'ok'})
	capsys.readouterr()
	shown_failure(run_backup, job)
	assert version_names(job, 0) == ['ok']
	assert name_lines(capsys, name_limited_vault) == lines_of(*in_monitor(job, name), cause=BACKSLASH_LINE)
	assert probes(name_limited_vault) == [name]


# ---- round 0.56.1, Task 11a's fix round 1: the three cases its acceptance names and no test above reaches (a held name on a pool; a held name on
# a vault mounted with windows_names; a held name renamed inside a held folder)


def test_on_a_pool_with_an_ntfs3_disk_a_held_backslash_name_loses_its_changes_and_keeps_its_delete(job, fake_pool, name_limited_vault, capsys):
	# FAILS: [at the first batch] 0.56 backs a\b's change up, with no line. A fake pool of two xfs disks, V0 of a\b and ok, then the second disk
	# ntfs3 (retyped()) with readlink_slashes on (the hand-over's forward link of a\b reads back slashed, as on an ntfs3 disk): a batch changing
	# a\b and ok commits ok's change, leaves a\b's out with BACKSLASH_LINE naming the disk (the batch passes no held for a change), the newest
	# version holding V0's bytes of a\b, nothing probed and nothing written on a disk; then its delete: committed, the newest version without a\b,
	# no line (on a pool a held name passes every rule, so the delete is judged by the path rule alone). After each batch the version before
	# reads a\b as the slashed path (read_slashed()), the known limitation
	disks = pool_of_types(job, fake_pool, name_limited_vault, 'xfs', 'xfs')
	seed_monitor(job, {'a\\b': 'v0', 'ok': 'ok'})
	a_b, ok = in_monitor(job, 'a\\b', 'ok')
	shown_failure(run_backup, job)
	assert version_names(job, 0) == ['a\\b', 'ok']
	retyped(fake_pool, name_limited_vault, disks[1], 'ntfs3')
	name_limited_vault.readlink_slashes = True
	capsys.readouterr()
	write(a_b, 'v1')
	write(ok, 'ok2')
	versions = shown_failure(watched, job, ('modify', a_b), ('modify', ok))
	assert len(versions) == 2 and read(os.path.join(versions[-1], 'ok')) == 'ok2' and read(os.path.join(versions[-1], 'a\\b')) == 'v0'
	assert backslash_lines(capsys, name_limited_vault) == {rv.shown(a_b): [f"{BACKSLASH_LINE}, on the pool's disk {disks[1]}; {BACKSLASH_END}"]}
	assert probes(name_limited_vault) == [] and disk_writes(name_limited_vault, disks) == []
	read_slashed(versions)
	os.remove(a_b)
	versions = shown_failure(watched, job, ('delete', a_b))
	assert len(versions) == 3 and version_names(job, 2) == ['ok']
	assert backslash_lines(capsys, name_limited_vault) == {}
	assert probes(name_limited_vault) == [] and disk_writes(name_limited_vault, disks) == []
	read_slashed(versions)


@pytest.mark.parametrize('changed', ['ok', 'a\\b'])
def test_with_windows_names_a_held_backslash_name_is_the_held_reserved_name_the_class_rule_judges(job, fake_pool, name_limited_vault, capsys, changed):
	# pin: passes on 0.56 (its class rule judged the name, as it does now, the backslash step coming after it). Q65 (iii), Q86, reference line 76: with
	# windows_names a held backslash name is a held reserved name. V0 of a\b and ok on a vault typed xfs, then typed ntfs3 with the stand-in's
	# windows and writes_only on (windows_names mounted on the vault now, as the held reserved name's test does). [ok] a change of ok fails the
	# attempt at the hand-over's forward link of a\b, with the plain line naming a\b (stopped_with()) and no version made, as for a held name of
	# a:b. [a\b] a change of a\b alone is left out with the class's line, cannot_store_line(EINVAL), which the class rule gives a held name too
	# off a pool (only the backslash step lets it pass), and the batch has nothing else to commit: no version, no stop. Neither logs the
	# backslash step's line
	fake_pool.add_mount(job.vault, 'xfs')
	seed_monitor(job, {'a\\b': 'v0', 'ok': 'ok'})
	shown_failure(run_backup, job)
	assert version_names(job, 0) == ['a\\b', 'ok']
	retyped(fake_pool, name_limited_vault, job.vault, 'ntfs3')
	name_limited_vault.windows = name_limited_vault.writes_only = True
	write(os.path.join(job.monitor, changed), 'v1')
	if changed == 'ok':
		out = stopped_with(job, capsys, 'a\\b')
		assert [os.path.basename(rel) for rel in refused_at(name_limited_vault, 'symlink')] == ['a\\b']
	else:
		versions = committed_versions(job)
		reason, out, _ = an_attempt(job, capsys)
		assert reason is None and committed_versions(job) == versions
		causes = {path: [rest.partition('; ')[0] for rest in rests] for path, rests in not_backed_up_in(out).items()}
		assert causes == {rv.shown(os.path.join(job.monitor, 'a\\b')): [cannot_store_line(errno.EINVAL)]}, out[-4000:]
	assert BACKSLASH_LINE not in out
	assert version_names(job, 0) == ['a\\b', 'ok'] and read(os.path.join(committed_versions(job)[0], 'a\\b')) == 'v0'


def test_a_held_name_renamed_inside_a_held_backslash_folder_is_in_the_newest_version_under_neither_name(job, fake_pool, name_limited_vault, capsys):
	# FAILS: 0.56 backs the rename up, so the newest version holds d\e/y. docs/limitations.md, the Q98 entry, and reference line 76: a held name
	# renamed inside a held folder whose name holds a backslash (mv 'd\e/x' 'd\e/y') is in the newest version under neither name, the source's
	# removal backed up and the target left out with its line (d\e/y's, the folder d\e not being new). V0 of d\e/x and ok on a vault typed xfs,
	# then typed ntfs3 with readlink_slashes on (the folder's forward link reads back slashed); the rename and a change of ok in one batch
	# (watched()), ok's change committed, the class asked once. The version before reads d\e and what is below it slashed (read_slashed_folder(),
	# the known limitation). The entry said "reasoned from the code, not run"; this runs it in the container
	fake_pool.add_mount(job.vault, 'xfs')
	seed_monitor(job, {'d\\e/x': 'v0', 'ok': 'ok'})
	d_e, x, y, ok = in_monitor(job, 'd\\e', 'd\\e/x', 'd\\e/y', 'ok')
	shown_failure(run_backup, job)
	assert version_names(job, 0) == ['d\\e', 'd\\e/x', 'ok']
	retyped(fake_pool, name_limited_vault, job.vault, 'ntfs3')
	name_limited_vault.readlink_slashes = True
	capsys.readouterr()
	os.rename(x, y)
	write(ok, 'ok2')
	versions = shown_failure(watched, job, ('move', y, x), ('modify', ok))
	assert len(versions) == 2 and read(os.path.join(versions[-1], 'ok')) == 'ok2'
	lines = backslash_lines(capsys, name_limited_vault)
	assert version_names(job, 1) == ['d\\e', 'ok'], (version_names(job, 1), lines)
	assert lines == {rv.shown(y): [f'{BACKSLASH_LINE}; {BACKSLASH_END}']}
	assert probes(name_limited_vault) == ['a\\b']
	read_slashed_folder(versions)


# ---- round 0.56.1, spec section 3, the link read-back (the user's answer of 2026-12-15, Q102 (a); every option of Q102 keeps it): a copied symlink
# whose text holds a backslash is read back, on any vault, and one the vault's filesystem gives back otherwise (ntfs3 reads each backslash as a
# slash, with and without windows_names, V-R1) is left out with its line (LINK_READ_BACK_LINE), its partial link removed; off a pool the
# drop-out probe reads its probe link back too, so a full comparison meeting only such a link makes no version. name_limited_vault()'s
# readlink_slashes stands for ntfs3's read-back


def vault_link_reads(monkeypatch, vault) -> list:
	'''
	The texts os.readlink() answers in the job vault of vault (name_limited_vault()'s) for a partial copy (a name ending with PARTIAL_COPY_SUFFIX)
	and for the drop-out probe's link in staging (.link-probe-...), as ('copy', text) and ('probe', text), in the order read: a stand-in
	wrapping the os.readlink() current at its setup (name_limited_vault()'s, with readlink_slashes), which changes no answer.
	'''
	reads, current = [], os.readlink
	def readlink(path, *args, **kwargs):
		text = current(path, *args, **kwargs)
		if isinstance(path, (str, bytes, os.PathLike)):
			at = os.path.abspath(os.fsdecode(path))
			name = os.path.basename(at)
			if at.startswith(vault.job_vault + '/') and name.endswith(rv.PARTIAL_COPY_SUFFIX):
				reads.append(('copy', text))
			elif at.startswith(vault.job_vault + '/') and name.startswith('.link-probe-'):
				reads.append(('probe', text))
		return text
	monkeypatch.setattr(os, 'readlink', readlink)
	return reads


def partial_files(version) -> list:
	'''The paths in the version folder whose name ends with PARTIAL_COPY_SUFFIX: a copy's partial file left behind.'''
	return [os.path.join(root, name) for root, folders, files in os.walk(version) for name in folders + files if name.endswith(rv.PARTIAL_COPY_SUFFIX)]


def links_read(monkeypatch, job, vault) -> list:
	'''
	Every os.readlink() at or under the job's monitored folder or the vault's job vault, in the order read, as a name: the path relative to the
	monitored folder, 'partial' for a partial copy (a name ending with PARTIAL_COPY_SUFFIX), 'probe' for the drop-out probe's link in the vault,
	and any other path in a folder of the vault as 'vault/' and its path relative to it (the job vault's own files, current_version among them, are
	none of the entries'). A stand-in wrapping the os.readlink() current at its setup, which changes no answer and notes a call before it is
	made, one that fails (EINVAL for a file) too: what a test counts to pin the cost of the read-back, a read of the source of each link copied
	and of nothing else in the monitored folder, and one of each copy.
	'''
	seen, current, monitor = [], os.readlink, os.path.abspath(job.monitor)
	def readlink(path, *args, **kwargs):
		if isinstance(path, (str, bytes, os.PathLike)):
			at = os.path.abspath(os.fsdecode(path))
			name = os.path.basename(at)
			if at.startswith(monitor + '/'):
				seen.append(at[len(monitor) + 1:])
			elif at.startswith(vault.job_vault + '/') and '/' in at[len(vault.job_vault) + 1:]:
				seen.append('partial' if name.endswith(rv.PARTIAL_COPY_SUFFIX) else 'probe' if name.startswith('.link-probe-') else 'vault/' + at[len(vault.job_vault) + 1:])
		return current(path, *args, **kwargs)
	monkeypatch.setattr(os, 'readlink', readlink)
	return seen


def link_probes_left(vault) -> list:
	'''The names of the drop-out check's probe links (link_refused_by_vault()) the vault's staging folder holds, which its scan would have to empty.'''
	staging = rv.staging_path(vault.job_vault)
	return [name for name in (os.listdir(staging) if os.path.isdir(staging) else []) if name.startswith('.link-probe-')]


@pytest.mark.parametrize('typed', ['ntfs3', 'xfs'])
def test_a_link_whose_text_reads_back_otherwise_is_left_out(job, fake_pool, name_limited_vault, monkeypatch, capsys, typed):
	# FAILS: 0.56 places l, reading x/y, and makes a version at each full comparison (V-R1's state, the stand-in's read-back). Off a pool, typed
	# by fake_pool.add_mount() (no type gate: the read-back alone decides), readlink_slashes on: V0 of ok, l -> x\y and m -> x/y holds ok and m
	# (reading x/y) and no l, l's line LINK_READ_BACK_LINE, no partial file left in V0; an os.readlink counter on V0's partial files (reached,
	# its reads answered slashed: the stand-in's) counts two, l's copy's read-back and m's copy's, asked whether its text has the form of the vault's own; then a full
	# comparison makes no version (the drop-out probe reads its probe link back, answered slashed, and unlinks it: no .link-probe- name is left in
	# staging), l's line again. The cost, Task 11b's review (Haiku): every os.readlink at or under the monitored folder and the job vault in V0's
	# walk is of the sources of l and m, of their copies (l's read back; m's asked whether its text has the form of the vault's own) and
	# the daemon's read of the text of m's copy in the version (a row's, read_vault_record()); none is of the source of ok, a regular file (a read
	# of every copy's source would read EINVAL, which finish_copies() takes as a change of the source, so no other assertion sees it)
	fake_pool.add_mount(job.vault, typed)
	name_limited_vault.readlink_slashes = True
	seed_monitor(job, {'ok': 'ok'})
	l, m = in_monitor(job, 'l', 'm')
	os.symlink('x\\y', l)
	os.symlink('x/y', m)
	reads = vault_link_reads(monkeypatch, name_limited_vault)
	seen = links_read(monkeypatch, job, name_limited_vault)
	capsys.readouterr()
	versions = shown_failure(run_backup, job)
	walked = sorted(seen)
	assert version_names(job, 0) == ['m', 'ok'] and os.readlink(os.path.join(versions[0], 'm')) == 'x/y'
	assert name_lines(capsys, name_limited_vault) == lines_of(l, cause=LINK_READ_BACK_LINE)
	assert partial_files(versions[0]) == []
	assert reads == [('copy', 'x/y')] * 2
	assert walked == sorted(['l', 'm', *['partial'] * 2, f'vault/{os.path.basename(versions[0])}/m']), walked
	reads.clear()
	assert shown_failure(run_backup, job) == versions
	assert name_lines(capsys, name_limited_vault) == lines_of(l, cause=LINK_READ_BACK_LINE)
	assert reads == [('probe', 'x/y')]
	assert link_probes_left(name_limited_vault) == []


@pytest.mark.parametrize('first', ['xfs', 'ntfs3'])
def test_on_a_pool_a_links_read_back_is_its_copys_disks(job, fake_pool, name_limited_vault, monkeypatch, capsys, first):
	# FAILS: [ntfs3] 0.56 places l, reading x/y.
	# pin: [xfs] passes on 0.56: l kept, reading x\y, on both.
	# A fake pool of the two types, first one first (pool_of_types()), category.create ff (every copy lands on the first disk), readlink_slashes
	# on where first is ntfs3 (the fake's writes land in the vault's own folder, so the stand-in stands for the first disk's answer): [xfs] V0
	# holds l, reading x\y, no line; [ntfs3] V0 without l, no partial file left, its line LINK_READ_BACK_LINE, the read-back reached (one read
	# of l's copy, answered slashed), and a full comparison then makes a version that changes nothing, with l's line again and the copy read
	# back again (the approved "A batch whose only changes are left out can still commit a version": a link on a pool counts a change, with no
	# probe)
	other = 'ntfs3' if first == 'xfs' else 'xfs'
	pool_of_types(job, fake_pool, name_limited_vault, first, other)
	fake_pool.set_option(job.vault, 'category.create', 'ff')
	name_limited_vault.readlink_slashes = first == 'ntfs3'
	seed_monitor(job, {'ok': 'ok'})
	l, = in_monitor(job, 'l')
	os.symlink('x\\y', l)
	reads = vault_link_reads(monkeypatch, name_limited_vault)
	capsys.readouterr()
	versions = shown_failure(run_backup, job)
	if first == 'xfs':
		assert version_names(job, 0) == ['l', 'ok'] and os.readlink(os.path.join(versions[0], 'l')) == 'x\\y'
		assert name_lines(capsys, name_limited_vault) == {}
		return
	assert version_names(job, 0) == ['ok'] and partial_files(versions[0]) == []
	assert name_lines(capsys, name_limited_vault) == lines_of(l, cause=LINK_READ_BACK_LINE)
	assert reads == [('copy', 'x/y')]
	reads.clear()
	now = shown_failure(run_backup, job)
	assert len(now) == 2 and version_names(job, 1) == ['ok'] and version_names(job, 0) == ['ok'] and read(os.path.join(now[-1], 'ok')) == 'ok'
	assert partial_files(now[-1]) == []
	assert name_lines(capsys, name_limited_vault) == lines_of(l, cause=LINK_READ_BACK_LINE)
	assert reads == [('copy', 'x/y')]


def test_a_link_the_version_holds_drops_out_of_the_next_when_it_reads_back_otherwise(job, name_limited_vault, monkeypatch, capsys):
	# FAILS: 0.56 places l in V1, reading x/z as the vault gives it back, with no line: nothing reads it back.
	# Task 11b's review (opus, finding 2): the read-back's branch that removes what the version holds (finish_copies(): discard_temp(), then
	# remove_now() where kind_in_version() finds the entry), which reference line 76 and "A symlink the vault can't hold is left out" promise: a link
	# 0.56 backed up drops out of the next version that compares it, the older versions keeping it. Off a pool, readlink_slashes off: V0 of ok and
	# l -> x\y holds l, reading x\y. Then readlink_slashes on, and l pointed at x\z (the batch is no all-dropped one: V0 holds l, so the drop-out
	# check leaves it to its copy): V1 holds ok alone, V0 still holds l, reading x\y, l's line is LINK_READ_BACK_LINE, the copy's one read is
	# counted (answered slashed: the stand-in reached), and neither version holds a partial file
	seed_monitor(job, {'ok': 'ok'})
	l, = in_monitor(job, 'l')
	os.symlink('x\\y', l)
	capsys.readouterr()
	versions = shown_failure(run_backup, job)
	assert version_names(job, 0) == ['l', 'ok'] and os.readlink(os.path.join(versions[0], 'l')) == 'x\\y'
	assert name_lines(capsys, name_limited_vault) == {}
	name_limited_vault.readlink_slashes = True
	os.unlink(l)
	os.symlink('x\\z', l)
	reads = vault_link_reads(monkeypatch, name_limited_vault)
	versions = shown_failure(run_backup, job)
	assert len(versions) == 2 and version_names(job, 1) == ['ok'] and version_names(job, 0) == ['l', 'ok']
	assert name_lines(capsys, name_limited_vault) == lines_of(l, cause=LINK_READ_BACK_LINE)
	assert reads == [('copy', 'x/z')]
	assert [partial_files(version) for version in versions] == [[], []]
	name_limited_vault.readlink_slashes = False
	assert os.readlink(os.path.join(versions[0], 'l')) == 'x\\y' and not os.path.lexists(os.path.join(versions[-1], 'l'))


@pytest.mark.parametrize('error', [errno.EIO, errno.EACCES, errno.ENOENT, errno.ENOTDIR, errno.EINVAL])
def test_a_failed_look_at_a_links_source_fails_the_attempt_and_a_change_of_it_places_the_copy(job, name_limited_vault, monkeypatch, capsys, error):
	# FAILS: [EIO] [EACCES] 66d8af0 (Task 11b's build; Haiku code, finding 1) takes every error of finish_copies()' readlink of the source as "the
	# source changed" and places l, reading x/y, with no line, where a look that failed is no answer; 0.56 reads nothing, and places l too.
	# pin: [ENOENT] [ENOTDIR] [EINVAL], the source gone or no longer a link, are such a change: the copy is placed as now, with no line (its
	# event backs it up at the next batch), as on 0.56.
	# Off a pool, readlink_slashes on, V0 of ok, then ok changed and l -> x\y made, and finish_copies()' own readlink of l (the stand-in answers
	# error for that call, by its caller's name, and no other) fails: for EIO and EACCES the attempt fails with a JobFailure that names the source
	# and the error (no version of it, no partial file), and the next attempt, the stand-in no longer failing, leaves l out with its line; for
	# the others V1 holds l, reading x/y, and no line
	seed_monitor(job, {'ok': 'ok'})
	l, = in_monitor(job, 'l')
	versions = shown_failure(run_backup, job)
	write(os.path.join(job.monitor, 'ok'), 'ok2')
	os.symlink('x\\y', l)
	name_limited_vault.readlink_slashes = True
	broken, current = [True], os.readlink
	def readlink(path, *args, **kwargs):
		if broken[0] and isinstance(path, str) and path == l and sys._getframe(1).f_code.co_name == 'finish_copies':
			raise OSError(error, os.strerror(error), path)
		return current(path, *args, **kwargs)
	monkeypatch.setattr(os, 'readlink', readlink)
	capsys.readouterr()
	if error in (errno.EIO, errno.EACCES):
		with pytest.raises(rv.JobFailure) as failure:
			run_backup(job)
		reason = rv.shown(failure.value.reason)
		assert reason.startswith(f'reading the text of {rv.shown(l)} to read its copy back failed: ') and os.strerror(error) in reason, reason
		assert not isinstance(failure.value, rv.VersionLookError) and committed_versions(job) == versions
		broken[0] = False
		capsys.readouterr()
		now = shown_failure(run_backup, job)
		assert len(now) == 2 and version_names(job, 1) == ['ok'] and read(os.path.join(now[-1], 'ok')) == 'ok2'
		assert name_lines(capsys, name_limited_vault) == lines_of(l, cause=LINK_READ_BACK_LINE)
		assert [partial_files(version) for version in now] == [[], []]
		return
	now = shown_failure(run_backup, job)
	assert len(now) == 2 and version_names(job, 1) == ['l', 'ok'] and read(os.path.join(now[-1], 'ok')) == 'ok2'
	assert name_lines(capsys, name_limited_vault) == {}
	assert [partial_files(version) for version in now] == [[], []]


@pytest.mark.parametrize('kind', ['link', 'file'])
def test_a_source_whose_first_look_failed_is_read_back_after_its_copy(job, name_limited_vault, monkeypatch, capsys, kind):
	# FAILS: [link] on 4561a54 cp_af_copy_path() takes a source whose lstat failed (EIO, a FUSE or network error) for no known link, so its copy is
	# never read back: l is placed in V0 reading x/y, with no line, though the vault gave back otherwise the text it was given (the final review,
	# Astra 5; 0.56 slashed every such link too, so it is no regression).
	# pin: [file] passes on 4561a54 too, as nothing is read back there for a source whose look failed; on the branch a regular file whose first
	# look failed is taken for a link, its source's readlink answering EINVAL, which finish_copies() takes as nothing to check, so the pin
	# guards that path: the copy is placed, no line, no failure.
	# Off a pool, readlink_slashes on (ntfs3's read-back), V0 of ok and l (a link x\y, or a file): a stand-in os.lstat fails once for l, only
	# where monitored_stat() looks for cp_af_copy_path() (asserted reached). [link] V0 holds ok alone, l's line is LINK_READ_BACK_LINE and no
	# partial file is left, as when the lstat worked; [link] makes two readlinks on the branch (the source's, then the copy's, reading x/y: the
	# stand-in's) and none on 4561a54, [file] one (the source's, EINVAL), and no assertion counts them.
	# [file] V0 holds ok and l, reading as written
	seed_monitor(job, {'ok': 'ok'})
	l, = in_monitor(job, 'l')
	if kind == 'link':
		os.symlink('x\\y', l)
	else:
		write(l, 'l')
	name_limited_vault.readlink_slashes = True
	failed, current = [], os.lstat
	def lstat(path, *args, **kwargs):
		if (not failed and isinstance(path, str) and path == l and sys._getframe(1).f_code.co_name == 'monitored_stat'
				and sys._getframe(2).f_code.co_name == 'cp_af_copy_path'):
			failed.append(path)
			raise OSError(errno.EIO, os.strerror(errno.EIO), path)
		return current(path, *args, **kwargs)
	monkeypatch.setattr(os, 'lstat', lstat)
	capsys.readouterr()
	versions = shown_failure(run_backup, job)
	assert failed == [l]
	assert [partial_files(version) for version in versions] == [[]]
	if kind == 'file':
		assert version_names(job, 0) == ['l', 'ok'] and read(os.path.join(versions[0], 'l')) == 'l'
		assert name_lines(capsys, name_limited_vault) == {}
		return
	assert version_names(job, 0) == ['ok']
	assert name_lines(capsys, name_limited_vault) == lines_of(l, cause=LINK_READ_BACK_LINE)


# round 0.56.2, spec section 6 (Q123 (a), chief's decision of 2026-12-17): a restore reads back a symlink whose text holds a backslash before it
# places it, one readlink of the vault's link and one of its copy, as the backup reads its copy back (finish_copies()), and fails that entry,
# final, where the target's filesystem reads the text back with each backslash a slash, as ntfs3 does (V-R1: with and without windows_names).
# The vault here keeps the text (the container's filesystem), as round 0.56.1's tests make one: V0 holds proj/l -> a\b beside proj/ok

def restore_command(job, capsys, path, *extra):
	'''The restore command of path for job, its rule written: (exit code, stdout, stderr).'''
	write_rule(job)
	capsys.readouterr()
	code = rv.run_command(['restore', path, *extra, '--rule', job.rule_path, '--state_dir', os.path.join(job.root, 'state')])
	captured = capsys.readouterr()
	return code, captured.out, captured.err


def a_link_in_v0(job, text='a\\b'):
	'''V0 of proj/ok and proj/l, a link of text (a backslash by default), on a vault that keeps the text; the link's monitored path.'''
	seed_monitor(job, {'proj/ok': 'ok'})
	l, = in_monitor(job, 'proj/l')
	os.symlink(text, l)
	versions = run_backup(job)
	assert len(versions) == 1 and os.readlink(os.path.join(versions[0], 'proj', 'l')) == text
	return l


def target_reads(monkeypatch, job, answer):
	'''
	A target-side stand-in for os.readlink, wrapping the function current here, for the reads the restore's read-back makes (its direct caller,
	link_read_back_slashed(), by its frame's name: the backup's finish_copies() never matches). answer(where, path, text) gives what such a read
	answers: where 'source' for a path in the job vault, 'copy' for the copy's staged name in the target's folder, text the real read's answer.
	The real read is made first: where it fails, its OSError is raised as it is, before answer is asked (answer sees only a read that worked, and
	raises its own error to fail one). Returns the list of (where, path) of each read it was asked, to assert it reached.
	'''
	current, reached = os.readlink, []
	vault = os.path.realpath(job.job_vault) + '/'
	def readlink(path, *args, **kwargs):
		if sys._getframe(1).f_code.co_name != 'link_read_back_slashed':
			return current(path, *args, **kwargs)
		where = 'source' if os.path.join(os.path.realpath(os.path.dirname(os.fsdecode(path))), '').startswith(vault) else 'copy'
		reached.append((where, os.fsdecode(path)))
		return answer(where, path, current(path, *args, **kwargs))
	monkeypatch.setattr(os, 'readlink', readlink)
	return reached


def slashed_by_the_target(where, path, text):
	'''ntfs3's read-back: a link's text read in the target's folder with each backslash a slash.'''
	return text.replace('\\', '/') if where == 'copy' else text


@pytest.mark.parametrize('how', ['inside_a_restored_folder', 'as_the_target_itself'])
def test_a_restore_onto_a_target_that_slashes_a_backslash_link_fails_that_entry(job, tmp_path, capsys, monkeypatch, how):
	# FAILS: on 0.56.1 (and on this branch before Task 14) at the reached-assertion: no restored link is read back there, so the stand-in is never
	# asked; past it the restore places the link as the vault holds it, counted restored, exit 0 (on a real ntfs3 target it reads back slashed).
	# On the branch: [inside_a_restored_folder] proj restored into a destination, [as_the_target_itself] proj/l restored into one (its copy staged
	# beside the target): the stand-in answers the copy's read slashed, as ntfs3 does, and the entry fails with FAILED proj/l and
	# LINK_SLASHED_ON_RESTORE, no run again offered, exit 1, nothing at its place and no partial file; in the first the rest (proj/ok)
	# is restored and the restore is final, no marker left (asserted by this case alone: a link as the target writes no marker, so no
	# run-again line prints there either way); in the second nothing else is (only proj/l is the target), so the destination holds nothing
	l = a_link_in_v0(job)
	out = str(tmp_path / 'out')
	os.mkdir(out)
	reached = target_reads(monkeypatch, job, slashed_by_the_target)
	path = os.path.join(job.monitor, 'proj') if how == 'inside_a_restored_folder' else l
	code, stdout, stderr = restore_command(job, capsys, path, out, '--version', '0')
	assert [where for where, _ in reached] == ['source', 'copy'], reached
	line = f'FAILED proj/l: {rv.LINK_SLASHED_ON_RESTORE}'
	assert code == rv.EXIT_COMMAND_FAILED, (stdout, stderr)
	assert line in stdout.splitlines() and line in stderr.splitlines()
	assert 'run the same restore again' not in stdout + stderr
	if how == 'inside_a_restored_folder':
		# finished: no marker left, as no failure is one a run again fixes
		target = os.path.join(out, 'proj')
		assert sorted(os.listdir(target)) == ['ok'] and read(os.path.join(target, 'ok')) == 'ok'
	else:
		assert os.listdir(out) == []


def test_a_restored_link_with_no_backslash_is_placed_as_before(job, tmp_path, capsys):
	# pin: asserts the outcome only (no stand-in, no count of readlink calls, which differ from 0.56.1's): proj restored into a destination, its
	# link a/b placed as the vault holds it, exit 0
	a_link_in_v0(job, 'a/b')
	out = str(tmp_path / 'out')
	os.mkdir(out)
	code, stdout, stderr = restore_command(job, capsys, os.path.join(job.monitor, 'proj'), out, '--version', '0')
	assert (code, stderr) == (0, ''), (code, stdout, stderr)
	assert os.readlink(os.path.join(out, 'proj', 'l')) == 'a/b' and read(os.path.join(out, 'proj', 'ok')) == 'ok'


@pytest.mark.parametrize('copy_reads', ['the_text_kept', 'other_text'])
def test_a_restored_link_the_target_gives_back_as_it_is_or_as_another_text_is_placed(job, tmp_path, capsys, monkeypatch, copy_reads):
	# pin: passes on 2086fe7 (Task 14's commit; tests-links 1 and 2 of its review's slices), where the new code puts the link at its place
	# unless the copy reads back as the source's text with each backslash a slash. On 0.56.1 it fails at the reached-assertion (no restored
	# link is read back there), its outcome past it the same. [the_text_kept] a target that keeps the backslash (ntfs-3g, ext4: the container's own filesystem,
	# no stand-in rewriting the text, which only records the two reads): the link placed with its text a\b, exit 0, nothing on stderr, and
	# both reads made (the source's, then the copy's). [other_text] the copy read back as a text that is not the source's slashed (x/y, as
	# a filesystem that rewrites in another way): placed as the vault holds it, as the backup's read-back places it, exit 0, the copy read
	# back as the second of the two reads
	def answer(where, path, text):
		return 'x/y' if where == 'copy' and copy_reads == 'other_text' else text
	a_link_in_v0(job)
	out = str(tmp_path / 'out')
	os.mkdir(out)
	reached = target_reads(monkeypatch, job, answer)
	code, stdout, stderr = restore_command(job, capsys, os.path.join(job.monitor, 'proj'), out, '--version', '0')
	assert [where for where, _ in reached] == ['source', 'copy'], reached
	assert (code, stderr) == (0, ''), (code, stdout, stderr)
	assert os.readlink(os.path.join(out, 'proj', 'l')) == 'a\\b' and read(os.path.join(out, 'proj', 'ok')) == 'ok'


@pytest.mark.parametrize('failure', ['source_ENOENT', 'source_ENOTDIR', 'source_EINVAL', 'copy_EINVAL', 'source_EIO', 'source_EACCES', 'copy_EIO', 'copy_EACCES',
	'copy_ENOENT', 'copy_ENOTDIR'])
def test_each_readlink_failure_of_a_restored_links_read_back(job, tmp_path, capsys, monkeypatch, failure):
	# FAILS: [all] on 0.56.1 (and on this branch before Task 14) the stand-in is never reached (no link is read back), at the reached-assertion.
	# Past it: [source_ENOENT] [source_ENOTDIR] [source_EINVAL] [copy_EINVAL] placed as now, which the branch keeps (the vault's link gone or no
	# link, a source whose first look failed copied as a possible link; the copy no link), as the backup's rule takes them; [source_EIO]
	# [source_EACCES] [copy_EIO] [copy_EACCES] 0.56.1 places it, the branch fails the entry with 'reading <path> back failed: <error>', a run
	# again offered, exit 1, nothing at its place. [copy_ENOENT] [copy_ENOTDIR] (pins: they pass on 2086fe7, whose rule excuses only the
	# copy's EINVAL, as spec section 6 says and as the backup's read-back of its copy (finish_copies()) does: a staged copy gone, or its folder
	# a file, is a race that placing would fail anyway): the same failure as the copy's EIO, which 0.56.1 places. proj restored into a destination, the
	# stand-in failing the one read failure names (the source's: a path in the job vault; the copy's: its staged name), with
	# OSError(errno, message, path); the copy's read is asked only past a source read that answered a text with a backslash
	where, name = failure.split('_')
	err = getattr(errno, name)
	def failing(asked, path, text):
		if asked == where:
			raise OSError(err, os.strerror(err), path)
		return text
	a_link_in_v0(job)
	out = str(tmp_path / 'out')
	os.mkdir(out)
	reached = target_reads(monkeypatch, job, failing)
	code, stdout, stderr = restore_command(job, capsys, os.path.join(job.monitor, 'proj'), out, '--version', '0')
	assert [asked for asked, _ in reached] == (['source'] if where == 'source' else ['source', 'copy']), reached
	target = os.path.join(out, 'proj')
	assert read(os.path.join(target, 'ok')) == 'ok'
	assert [name for name in os.listdir(target) if name.endswith(rv.PARTIAL_COPY_SUFFIX)] == []
	# placed as before: the source's ENOENT, ENOTDIR and EINVAL, and the copy's EINVAL alone
	if (where == 'source' and err in (errno.ENOENT, errno.ENOTDIR, errno.EINVAL)) or (where == 'copy' and err == errno.EINVAL):
		assert (code, stderr) == (0, ''), (code, stdout, stderr)
		assert os.readlink(os.path.join(target, 'l')) == 'a\\b'
		return
	path = [path for asked, path in reached if asked == where][0]
	line = f'FAILED proj/l: reading {path} back failed: {os.strerror(err)}'
	assert code == rv.EXIT_COMMAND_FAILED, (stdout, stderr)
	assert rv.shown(line) in stdout.splitlines() and rv.shown(line) in stderr.splitlines()
	assert '1 failed: run the same restore again to retry them' in stdout
	assert sorted(os.listdir(target)) == sorted(['ok', rv.RESTORE_MARKER_NAME])


def test_a_cifs_vault_has_a_unit_of_100_ns_and_a_time_inside_it_is_equal():
	# FAILS: on fc3b9d6 vault_time_unit() answers 1 for cifs (b'cifs' is not in TIME_UNITS), and times_differ() then takes the cut time for a change.
	# A mount table typing the vault's mount cifs (the type the test VM's mountinfo gave a share, 2026-12-17) gives 100, and so does smb3, the type
	# mount -t smb3 shows (FAILS on 0.56.4, which answers 1); the VM's pair, the monitored ...917 and the copy's ...900, is one time at that unit
	table = rv.parse_mount_table(b'22 1 8:1 / / rw - ext4 /dev/sda1 rw\n30 22 0:40 / /reverb_test_share rw - cifs //server/share rw\n'
		b'31 22 0:41 / /reverb_test_smb3 rw - smb3 //server/other rw\n')
	unit = rv.vault_time_unit(table, '/reverb_test_share/job', None)
	assert unit == 100 and rv.vault_time_unit(table, '/reverb_test_smb3/job', None) == 100
	assert not rv.times_differ(1797234351784360917, 1797234351784360900, unit)
	assert rv.times_differ(1797234351784360917, 1797234351784361000, unit)
