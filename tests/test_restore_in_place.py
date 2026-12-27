import errno
import io
import json
import os
import re
import shutil
import signal
import stat
import sys
import time
import types
from collections import deque, OrderedDict
import pytest
import reverberator as rv
from tests.harness import a_mode_other_than, seed_monitor, run_backup, write_rule, rule_row, event_entry
from tests.test_restore import (Terminal, write, backup, versions, version_path, restore, destination, tree, partial_files, snapshot, stopped_during_its_copy, too_many_links,
	turned_reason)
from tests.test_status_command import write_state, daemon_record, job_record

pytestmark = pytest.mark.unit

ROOT = os.geteuid() == 0
# another user's id, for what root can hand to someone else
OTHER = 65534
# trusted.* names, which only root can list, read or write
root_only = pytest.mark.skipif(not ROOT, reason='trusted.* extended attributes need root')


@pytest.fixture(autouse=True)
def _fast(poll_fast):
	return poll_fast


def asides(folder, name):
	'''What a restore in place moved name aside to, in folder.'''
	return sorted(entry for entry in os.listdir(folder) if entry.startswith(name + '.before-restore-'))


def metadata(path):
	st = os.lstat(path)
	return st.st_mode, st.st_uid, st.st_gid, st.st_mtime_ns


def kept_root_metadata(version):
	'''metadata() of the monitored root as version's folder keeps it (trusted.reverberator.root).'''
	if not ROOT:
		pytest.skip('trusted.* extended attributes need root')
	root = rv.load_root_meta(version)
	return stat.S_IFDIR | root.mode, root.uid, root.gid, root.mtime_ns


def inodes(top):
	return {rel: os.lstat(os.path.join(top, rel)).st_ino for rel, text in tree(top).items() if text is not None and rel != rv.RESTORE_MARKER_NAME}


def twenty_files(job, folder='proj'):
	files = {f'{folder}/f{i:02}.txt': str(i) for i in range(20)}
	seed_monitor(job, files)
	run_backup(job)
	write_rule(job)
	return {rel[len(folder) + 1:]: text for rel, text in files.items()}


def interrupted(tmp_path, capsys, monkeypatch, path, *extra):
	'''Run a restore that a Ctrl-C stops once its first RESTORE_COPY_BATCH (here 5) of copies are in place.'''
	monkeypatch.setattr(rv, 'RESTORE_COPY_BATCH', 5)
	finish_restore_copies = rv.finish_restore_copies
	calls = []

	def stopping(pending, *rest):
		calls.append(len(pending))
		if len(calls) == 2:
			raise KeyboardInterrupt
		return finish_restore_copies(pending, *rest)
	monkeypatch.setattr(rv, 'finish_restore_copies', stopping)
	try:
		return restore(tmp_path, capsys, path, *extra)
	finally:
		monkeypatch.setattr(rv, 'finish_restore_copies', finish_restore_copies)


def mark(target, job, rel, version_name):
	'''target made by hand as a restore's unfinished output, as an earlier run of it leaves it.'''
	os.mkdir(target)
	os.chmod(target, 0o700)
	marker = os.path.join(target, rv.RESTORE_MARKER_NAME)
	with open(marker, 'w', encoding='utf-8') as f:
		json.dump({'job': job.job_name, 'path': rel, 'version': version_name}, f)
	os.chmod(marker, 0o600)
	return marker


def until_then(target):
	'''What a folder restore that did not complete says it leaves until it is run again.'''
	owner = 'root' if ROOT else f'uid {os.geteuid()}'
	return f'Until then {target} stays private (mode 0700), and its folders not yet given their own owners, modes and times stay owned by {owner}'


@pytest.fixture
def frozen_disk(job, monkeypatch):
	'''The free space of the monitored path as it is the first time it is asked, so a busy disk cannot move it between the command's reading and the test's.'''
	statvfs = os.statvfs
	held = []
	def frozen(path):
		if os.fspath(path) == job.monitor:
			if not held:
				held.append(statvfs(path))
			return held[0]
		return statvfs(path)
	monkeypatch.setattr(os, 'statvfs', frozen)


def disk_line(root, version):
	'''The line a whole-job restore in place shows about the filesystem it writes to.'''
	mount_point, source = rv.mount_holding(rv.current_mount_table(), root)
	st = os.statvfs(root)
	return (f'Restoring the whole job into {root} from V{version.number} of {rv.show_version_time(version)}, on the filesystem mounted at {mount_point} ({source}): '
		f'{rv.show_size(st.f_bavail * st.f_frsize)} free, V{version.number} took {rv.show_size(version.size)} in the vault')


def target_of(name, tmp_path):
	return str(tmp_path / name / 'proj')


def test_in_place_moves_the_current_file_aside(job, tmp_path, capsys):
	seed_monitor(job, {'a.txt': 'v0', 'b.txt': 'b'})
	run_backup(job)
	write_rule(job)
	write(job, 'a.txt', 'edited')
	path = f'{job.monitor}/a.txt'
	code, stdout, err = restore(tmp_path, capsys, path, '--in-place', '--version', '0')
	assert (code, err) == (0, '')
	with open(path, encoding='utf-8') as f:
		assert f.read() == 'v0'
	[aside] = asides(job.monitor, 'a.txt')
	assert re.fullmatch(r'a\.txt\.before-restore-\d{4}-\d\d-\d\d_\d\d-\d\d-\d\d', aside)
	with open(os.path.join(job.monitor, aside), encoding='utf-8') as f:
		assert f.read() == 'edited'
	assert stdout.split('\n') == [f'Moved {path} aside to {job.monitor}/{aside}', f'Restored 1 entries ({rv.show_size(2)}) from V0 to {path}', '']
	held = os.path.join(version_path(job, 0), 'a.txt')
	assert metadata(path) == metadata(held)
	assert sorted(os.listdir(job.monitor)) == sorted(['a.txt', aside, 'b.txt'])
	# nothing there: nothing to move aside
	os.remove(path)
	code, stdout, _ = restore(tmp_path, capsys, path, '--in-place', '--version', '0')
	assert code == 0 and stdout.startswith('Restored 1 entries')
	assert asides(job.monitor, 'a.txt') == [aside]


def test_a_file_restore_in_place_stopped_during_its_copy_leaves_no_partial_file(job, tmp_path, capsys, monkeypatch):
	# FAILS: 0.55.8 leaves .<32 hex>.reverberator-partial in the monitored folder, beside the target, where the next backup
	# keeps it
	seed_monitor(job, {'a.txt': 'x' * 100_000, 'b.txt': 'b'})
	run_backup(job)
	write_rule(job)
	path = f'{job.monitor}/a.txt'
	# gone from the monitored folder first: a new restore, which moves nothing aside
	os.remove(path)
	held = tree(job.monitor)
	with stopped_during_its_copy(monkeypatch, job.monitor, 'SIGINT') as sent:
		code, stdout, err = restore(tmp_path, capsys, path, '--in-place', '--version', '0')
	assert (code, stdout, err) == (rv.EXIT_COMMAND_FAILED, '', 'Interrupted\n')
	assert sent == ['SIGINT']
	assert partial_files(job.monitor) == []
	# what it held, without the file
	assert tree(job.monitor) == held == {'b.txt': 'b'}


def test_move_aside_never_takes_a_name_in_use(tmp_path, monkeypatch):
	monkeypatch.setattr(rv.time, 'strftime', lambda *args: '2026-10-21_10-00-00')
	path = str(tmp_path / 'x')
	os.mkdir(path)
	taken = f'{path}.before-restore-2026-10-21_10-00-00'
	os.mkdir(taken)
	os.symlink('nowhere', taken + '-1')
	assert rv.move_aside(path) == taken + '-2'
	assert not os.path.lexists(path) and os.path.isdir(taken + '-2') and os.listdir(taken) == []
	# a symlink is moved as it is, never followed
	os.symlink(str(tmp_path / 'elsewhere'), path)
	os.mkdir(tmp_path / 'elsewhere')
	assert rv.move_aside(path) == taken + '-3'
	assert os.readlink(taken + '-3') == str(tmp_path / 'elsewhere') and os.listdir(tmp_path / 'elsewhere') == []


def test_in_place_folder_is_restored_exactly(job, tmp_path, capsys):
	seed_monitor(job, {'proj/a.txt': 'a', 'proj/sub/b.txt': 'b', 'other.txt': 'o'})
	os.chmod(f'{job.monitor}/proj', 0o751)
	run_backup(job)
	write_rule(job)
	write(job, 'proj/added.txt', 'new')
	write(job, 'proj/a.txt', 'a2')
	target = f'{job.monitor}/proj'
	code, stdout, err = restore(tmp_path, capsys, target, '--in-place', '--version', '0')
	assert (code, err) == (0, '')
	assert tree(target) == {'a.txt': 'a', 'sub/': None, 'sub/b.txt': 'b'}
	[aside] = asides(job.monitor, 'proj')
	assert tree(os.path.join(job.monitor, aside)) == {'a.txt': 'a2', 'added.txt': 'new', 'sub/': None, 'sub/b.txt': 'b'}
	assert stdout.split('\n')[0] == f'Moved {target} aside to {job.monitor}/{aside}'
	assert metadata(target) == metadata(os.path.join(version_path(job, 0), 'proj'))
	assert sorted(os.listdir(job.monitor)) == sorted(['proj', aside, 'other.txt'])


def test_in_place_folder_taken_right_after_the_move_aside(job, tmp_path, capsys, monkeypatch):
	seed_monitor(job, {'proj/a.txt': 'a'})
	run_backup(job)
	write_rule(job)
	write(job, 'proj/a.txt', 'a2')
	target = f'{job.monitor}/proj'
	move_aside = rv.move_aside

	def taken_meanwhile(path):
		aside = move_aside(path)
		# as by another program writing there
		os.mkdir(path)
		write(job, 'proj/new.txt', 'new')
		return aside
	monkeypatch.setattr(rv, 'move_aside', taken_meanwhile)
	code, stdout, err = restore(tmp_path, capsys, target, '--in-place', '--version', '0')
	[aside] = asides(job.monitor, 'proj')
	assert code == rv.EXIT_COMMAND_FAILED
	assert stdout == f'Moved {target} aside to {job.monitor}/{aside}\n'
	assert err == f'{target} was taken meanwhile, right after what was there was moved aside to {job.monitor}/{aside}: nothing was restored; run the restore again to move that aside too\n'
	assert tree(os.path.join(job.monitor, aside)) == {'a.txt': 'a2'} and tree(target) == {'new.txt': 'new'}


def test_in_place_root_needs_an_empty_root(job, frozen_disk, tmp_path, capsys):
	seed_monitor(job, {'a.txt': 'a', 'd/b.txt': 'b', 'lost+found/': None})
	os.chmod(f'{job.monitor}/lost+found', 0o700)
	run_backup(job)
	write_rule(job)
	before = tree(job.monitor)
	code, stdout, err = restore(tmp_path, capsys, job.monitor, '--in-place', '--version', '0', '--yes')
	assert (code, stdout) == (rv.EXIT_USAGE, '')
	assert f'{job.monitor} is not empty' in err and 'restore it into a folder instead' in err
	assert tree(job.monitor) == before and asides(tmp_path, 'monitor') == []
	# a replaced disk: nothing on it but lost+found
	shutil.rmtree(job.monitor)
	os.mkdir(job.monitor)
	os.mkdir(f'{job.monitor}/lost+found', 0o700)
	write(job, 'lost+found/#1234', 'found')
	code, stdout, err = restore(tmp_path, capsys, job.monitor, '--in-place', '--version', '0', '--yes')
	assert (code, stdout) == (rv.EXIT_USAGE, '') and 'is not empty' in err
	assert tree(job.monitor) == {'lost+found/': None, 'lost+found/#1234': 'found'}
	os.remove(f'{job.monitor}/lost+found/#1234')
	shown_disk = disk_line(job.monitor, versions(job)[0])
	code, stdout, err = restore(tmp_path, capsys, job.monitor, '--in-place', '--version', '0', '--yes')
	assert code == 0 and err.startswith('Restoring the whole job into ')
	assert tree(job.monitor) == {'a.txt': 'a', 'd/': None, 'd/b.txt': 'b', 'lost+found/': None}
	# the root and lost+found, the new disk's own, with the version's metadata: the root's as its version folder keeps it
	assert (err, stdout) == (f'{shown_disk}\n', f'Restored 5 entries ({rv.show_size(2)}) from V0 to {job.monitor}\n')
	assert metadata(job.monitor) == kept_root_metadata(version_path(job, 0))
	assert metadata(f'{job.monitor}/lost+found') == metadata(os.path.join(version_path(job, 0), 'lost+found'))


@pytest.mark.parametrize('mode', [0o777, 0o770, 0o702], ids=['open_to_all', 'open_to_its_group', 'open_to_others'])
def test_in_place_root_takes_no_lost_and_found_others_can_write_in(mode, job, frozen_disk, tmp_path, capsys):
	# FAILS: restored, exit 0. One who has that folder open changes names in it while the restore writes, however private the root is made
	seed_monitor(job, {'a.txt': 'a'})
	run_backup(job)
	write_rule(job)
	os.remove(f'{job.monitor}/a.txt')
	found = f'{job.monitor}/lost+found'
	os.mkdir(found)
	os.chmod(found, mode)
	code, stdout, err = restore(tmp_path, capsys, job.monitor, '--in-place', '--version', '0', '--yes')
	assert (code, stdout) == (rv.EXIT_USAGE, '') and f'{job.monitor} is not empty' in err and 'remove any other empty one with rmdir, unmounting first what is mounted on it' in err, (code, stdout, err)
	assert os.listdir(job.monitor) == ['lost+found'] and not os.listdir(found)
	# the way out as the text says it
	os.rmdir(found)
	code, stdout, err = restore(tmp_path, capsys, job.monitor, '--in-place', '--version', '0', '--yes')
	assert code == 0 and tree(job.monitor) == {'a.txt': 'a'}, (code, stdout, err)


def test_in_place_never_moves_a_vault_aside(job, tmp_path, capsys):
	seed_monitor(job, {'data/a.txt': 'a', 'b.txt': 'b'})
	run_backup(job)
	# another job keeps its vault in this job's monitored path
	other_vault = f'{job.monitor}/data/vaults'
	os.makedirs(other_vault)
	other = job._replace(job_name='two', monitor=str(tmp_path / 'two'), vault=other_vault)
	os.mkdir(other.monitor)
	write_rule(job, extra_rows=[rule_row(other)])
	before = tree(job.monitor)
	code, stdout, err = restore(tmp_path, capsys, f'{job.monitor}/data', '--in-place', '--version', '0')
	assert (code, stdout) == (rv.EXIT_USAGE, '')
	assert f'holds the vault {other_vault}' in err
	assert tree(job.monitor) == before and asides(job.monitor, 'data') == []


def test_interrupted_restore_picks_up(job, tmp_path, capsys, monkeypatch):
	files = twenty_files(job)
	out = destination(tmp_path)
	target = os.path.join(out, 'proj')
	marker = os.path.join(target, rv.RESTORE_MARKER_NAME)
	code, stdout, err = interrupted(tmp_path, capsys, monkeypatch, f'{job.monitor}/proj', out, '--version', '0', '--threads', '2')
	assert (code, stdout) == (rv.EXIT_COMMAND_FAILED, '')
	assert err == f'Stopping: writing what was restored into {target} out to disk first, which takes as long as the disk needs\nInterrupted: run the same restore again to pick it up, or again with --accept to keep what it restored as it is. {until_then(target)}\n'
	# marked as this restore's own, written whole and private, and the output kept private; stopped before its sync, it
	# synced its copies on its way out, so the marker no longer says they are not known to be on disk
	with open(marker, encoding='utf-8') as f:
		# the restore made the target: its marker says so, for the way out of a recopy that keeps failing
		assert json.load(f) == {'job': job.job_name, 'path': 'proj', 'version': versions(job)[0].name, 'made': True, 'disks': []}
	assert rv.read_restore_marker(target) == {'job': job.job_name, 'path': 'proj', 'version': versions(job)[0].name, 'made': True, 'disks': []}
	assert stat.S_IMODE(os.lstat(marker).st_mode) == 0o600
	assert stat.S_IMODE(os.lstat(target).st_mode) == 0o700
	before = inodes(target)
	assert len(before) == 5 and partial_files(out) == []
	code, stdout, err = restore(tmp_path, capsys, f'{job.monitor}/proj', out, '--version', '0', '--threads', '2')
	assert (code, err) == (0, '')
	assert tree(target) == files
	# what the first run restored is kept as it is
	assert {rel: ino for rel, ino in inodes(target).items() if rel in before} == before
	size = sum(len(text) for rel, text in files.items() if rel not in before)
	assert stdout == f'Restored 16 entries ({rv.show_size(size)}) from V0 to {target}, keeping 5 already there\n'
	assert metadata(target) == metadata(os.path.join(version_path(job, 0), 'proj'))
	assert partial_files(out) == []


def test_resume_refuses_a_marker_for_another_version(job, tmp_path, capsys):
	seed_monitor(job, {'proj/a.txt': 'a'})
	run_backup(job)
	write(job, 'proj/a.txt', 'a1')
	backup(job, ('proj/a.txt', 'modify'))
	write_rule(job)
	v0, v1 = versions(job)
	out = destination(tmp_path)
	target = os.path.join(out, 'proj')
	mark(target, job, 'proj', v0.name)
	before = tree(target)
	code, stdout, err = restore(tmp_path, capsys, f'{job.monitor}/proj', out, '--version', '1')
	assert (code, stdout) == (rv.EXIT_USAGE, '')
	assert v0.name in err and job.job_name in err and 'proj' in err
	assert tree(target) == before
	# another path, or another job, is named too
	other = destination(tmp_path, 'other')
	mark(os.path.join(other, 'proj'), job, 'old/proj', v1.name)
	code, _, err = restore(tmp_path, capsys, f'{job.monitor}/proj', other, '--version', '1')
	assert code == rv.EXIT_USAGE and 'old/proj' in err
	# in place too, and nothing is moved aside
	shutil.rmtree(f'{job.monitor}/proj')
	mark(f'{job.monitor}/proj', job, 'proj', v0.name)
	code, _, err = restore(tmp_path, capsys, f'{job.monitor}/proj', '--in-place', '--version', '1')
	assert code == rv.EXIT_USAGE and v0.name in err
	assert asides(job.monitor, 'proj') == []


def test_unmarked_output_is_never_touched(job, tmp_path, capsys):
	seed_monitor(job, {'proj/a.txt': 'a', 'proj/b.txt': 'b'})
	run_backup(job)
	write_rule(job)
	out = destination(tmp_path)
	target = os.path.join(out, 'proj')
	os.mkdir(target, 0o700)
	with open(os.path.join(target, 'a.txt'), 'w', encoding='utf-8') as f:
		f.write('mine')
	before = tree(target), metadata(target)
	code, stdout, err = restore(tmp_path, capsys, f'{job.monitor}/proj', out, '--version', '0')
	assert (code, stdout) == (rv.EXIT_USAGE, '')
	assert 'already exists' in err
	assert (tree(target), metadata(target)) == before


def watch_folder_meta(monkeypatch, marker):
	'''Each folder restore_folder_meta() is given, with whether the marker was there then.'''
	handed = []
	restore_folder_meta = rv.restore_folder_meta

	def watching(source, dest, **kwargs):
		handed.append((dest, os.path.lexists(marker)))
		return restore_folder_meta(source, dest, **kwargs)
	monkeypatch.setattr(rv, 'restore_folder_meta', watching)
	return handed


def test_failures_keep_the_marker_and_a_rerun_retries(job, tmp_path, capsys, monkeypatch):
	seed_monitor(job, {'proj/a.txt': 'a', 'proj/b.txt': 'b', 'proj/sub/c.txt': 'c'})
	if ROOT:
		# someone else's folder, theirs only once the restore is complete
		os.chown(f'{job.monitor}/proj/sub', OTHER, OTHER)
	run_backup(job)
	write(job, 'proj/a.txt', 'a1')
	backup(job, ('proj/a.txt', 'modify'))
	write_rule(job)
	held = os.path.join(version_path(job, 1), 'proj/b.txt')
	with open(held, encoding='utf-8') as f:
		kept_copy = f.read()
	st = os.lstat(held)
	os.remove(held)
	out = destination(tmp_path)
	target = os.path.join(out, 'proj')
	marker = os.path.join(target, rv.RESTORE_MARKER_NAME)
	code, stdout, err = restore(tmp_path, capsys, f'{job.monitor}/proj', out, '--version', '0')
	assert code == rv.EXIT_COMMAND_FAILED
	lines = stdout.rstrip('\n').split('\n')
	assert lines[1].startswith('FAILED proj/b.txt: not in V0: ')
	assert lines[-1] == f'1 failed: run the same restore again to retry them, or again with --accept to keep the result as it is. {until_then(target)}'
	assert os.path.isfile(marker)
	assert stat.S_IMODE(os.lstat(target).st_mode) == 0o700
	# every folder as the restore made it, for a re-run to write into: none handed to its owner yet
	assert os.lstat(os.path.join(target, 'sub')).st_uid == os.geteuid()
	# the copy put back by hand, as from another disk
	with open(held, 'w', encoding='utf-8') as f:
		f.write(kept_copy)
	os.utime(held, ns=(st.st_atime_ns, st.st_mtime_ns))
	before = inodes(target)
	handed = watch_folder_meta(monkeypatch, marker)
	code, stdout, err = restore(tmp_path, capsys, f'{job.monitor}/proj', out, '--version', '0')
	assert (code, err) == (0, '')
	# the marker stays through the inner folders, so a crash among them leaves a restore to pick up; the target is last
	assert handed == [(os.path.join(target, 'sub'), True), (target, False)]
	# the target and its folder, and b.txt; a.txt and sub/c.txt were there
	assert stdout == f'Restored 3 entries ({rv.show_size(1)}) from V0 to {target}, keeping 2 already there\n'
	assert tree(target) == {'a.txt': 'a', 'b.txt': 'b', 'sub/': None, 'sub/c.txt': 'c'}
	assert {rel: ino for rel, ino in inodes(target).items() if rel in before} == before
	for rel in ('', 'sub'):
		assert metadata(os.path.join(target, rel)) == metadata(os.path.realpath(os.path.join(version_path(job, 0), 'proj', rel))), rel


def test_in_place_rerun_does_not_move_aside_again(job, tmp_path, capsys, monkeypatch):
	files = twenty_files(job)
	write(job, 'proj/f00.txt', 'edited')
	target = f'{job.monitor}/proj'
	code, stdout, err = interrupted(tmp_path, capsys, monkeypatch, target, '--in-place', '--version', '0')
	assert code == rv.EXIT_COMMAND_FAILED
	assert err.startswith(f'Stopping: writing what was restored into {target} out to disk first') and '\nInterrupted: run the same restore again to pick it up' in err
	[aside] = asides(job.monitor, 'proj')
	assert stdout == f'Moved {target} aside to {job.monitor}/{aside}\n'
	code, stdout, err = restore(tmp_path, capsys, target, '--in-place', '--version', '0')
	assert (code, err) == (0, '')
	assert asides(job.monitor, 'proj') == [aside]
	assert stdout.startswith('Restored ') and 'keeping 5 already there' in stdout
	assert tree(target) == files
	assert tree(os.path.join(job.monitor, aside))['f00.txt'] == 'edited'


def test_in_place_root_asks_while_the_daemon_runs_the_job(job, frozen_disk, tmp_path, capsys, monkeypatch):
	seed_monitor(job, {'a.txt': 'a'})
	run_backup(job)
	write_rule(job)
	os.remove(f'{job.monitor}/a.txt')
	write_state(tmp_path, 'daemon.json', daemon_record(job))
	write_state(tmp_path, f'job-{job.job_name}.json', job_record(job))
	shown_disk = disk_line(job.monitor, versions(job)[0])
	running = f'reverberator is running job {job.job_name}, which will back the restore up as one large change'
	monkeypatch.setattr(sys, 'stdin', io.StringIO('y\n'))
	code, stdout, err = restore(tmp_path, capsys, job.monitor, '--in-place', '--version', '0')
	assert (code, stdout) == (rv.EXIT_USAGE, '')
	assert '--yes' in err and running in err
	assert os.listdir(job.monitor) == []
	# asked on a terminal: only yes goes on
	monkeypatch.setattr(sys, 'stdin', Terminal('n\n'))
	code, stdout, err = restore(tmp_path, capsys, job.monitor, '--in-place', '--version', '0')
	assert code == rv.EXIT_COMMAND_FAILED and 'Cancelled' in err
	assert err == f'{shown_disk}\n{running}\nContinue? [y/N] Cancelled\n' and stdout == ''
	assert os.listdir(job.monitor) == []
	monkeypatch.setattr(sys, 'stdin', Terminal('y\n'))
	code, stdout, err = restore(tmp_path, capsys, job.monitor, '--in-place', '--version', '0')
	assert code == 0 and err.startswith('Restoring the whole job into ')
	assert tree(job.monitor) == {'a.txt': 'a'}
	os.remove(f'{job.monitor}/a.txt')
	monkeypatch.setattr(sys, 'stdin', io.StringIO(''))
	code, stdout, err = restore(tmp_path, capsys, job.monitor, '--in-place', '--version', '0', '--yes')
	assert code == 0 and err.startswith('Restoring the whole job into ')
	assert err == f'{shown_disk}\n{running}\n' and stdout.startswith('Restored ') and tree(job.monitor) == {'a.txt': 'a'}
	# a stopped job backs nothing up: the disk is still shown and asked about
	os.remove(f'{job.monitor}/a.txt')
	write_state(tmp_path, f'job-{job.job_name}.json', job_record(job, state='stopped'))
	monkeypatch.setattr(sys, 'stdin', Terminal('y\n'))
	code, stdout, err = restore(tmp_path, capsys, job.monitor, '--in-place', '--version', '0')
	assert code == 0 and err.startswith('Restoring the whole job into ')
	assert err == f'{shown_disk}\nContinue? [y/N] ' and stdout.startswith('Restored ')


def refuses_an_untrusted_marker(job, tmp_path, capsys, name, prepare, *found):
	'''A marker of this restore that prepare(target, marker) makes untrustworthy: the run is refused and touches nothing.'''
	v0 = versions(job)[0]
	out = destination(tmp_path, name)
	target = os.path.join(out, 'proj')
	marker = mark(target, job, 'proj', v0.name)
	prepare(target, marker)
	before = tree(target), metadata(target)
	code, stdout, err = restore(tmp_path, capsys, f'{job.monitor}/proj', out, '--version', '0')
	assert (code, stdout) == (rv.EXIT_USAGE, ''), name
	assert all(part in err for part in found), (name, err)
	assert (tree(target), metadata(target)) == before, name


def test_resume_refuses_a_marker_it_cannot_trust_without_root(job, tmp_path, capsys):
	# the cases no other user is needed for
	seed_monitor(job, {'proj/a.txt': 'a'})
	run_backup(job)
	write_rule(job)

	def open_to_others(target, marker):
		os.chmod(target, 0o777)
	refuses_an_untrusted_marker(job, tmp_path, capsys, 'open', open_to_others, f'{target_of("open", tmp_path)} holds a restore marker', 'other users can write')

	def linked(target, marker):
		os.rename(marker, str(tmp_path / 'real_marker'))
		os.symlink(str(tmp_path / 'real_marker'), marker)
	refuses_an_untrusted_marker(job, tmp_path, capsys, 'linked', linked, rv.RESTORE_MARKER_NAME, 'not a regular file')

	def garbled(target, marker):
		with open(marker, 'w', encoding='utf-8') as f:
			f.write('{not json')
	refuses_an_untrusted_marker(job, tmp_path, capsys, 'garbled', garbled, rv.RESTORE_MARKER_NAME, 'cannot be read')

	def not_json_object(target, marker):
		with open(marker, 'w', encoding='utf-8') as f:
			f.write('[1, 2]')
	refuses_an_untrusted_marker(job, tmp_path, capsys, 'array', not_json_object, rv.RESTORE_MARKER_NAME, 'cannot be read')


@pytest.mark.skipif(not ROOT, reason='needs root to hand folders to another user')
def test_resume_refuses_a_marker_it_cannot_trust(job, tmp_path, capsys):
	seed_monitor(job, {'proj/a.txt': 'a'})
	run_backup(job)
	write_rule(job)
	v0 = versions(job)[0]
	refused = lambda name, prepare, *found: refuses_an_untrusted_marker(job, tmp_path, capsys, name, prepare, *found)
	# planted in a folder another user owns, or can write to: a restore must never write into a folder they control
	refused('theirs', lambda target, marker: os.chown(target, OTHER, OTHER), f'{target_of("theirs", tmp_path)} holds a restore marker', f'uid {OTHER}')
	refused('their_marker', lambda target, marker: os.chown(marker, OTHER, OTHER), rv.RESTORE_MARKER_NAME, f'uid {OTHER}')
	# in place, another user's folder holding a marker is neither picked up nor moved aside
	shutil.rmtree(f'{job.monitor}/proj')
	mark(f'{job.monitor}/proj', job, 'proj', v0.name)
	os.chown(f'{job.monitor}/proj', OTHER, OTHER)
	before = tree(f'{job.monitor}/proj')
	code, stdout, err = restore(tmp_path, capsys, f'{job.monitor}/proj', '--in-place', '--version', '0')
	assert (code, stdout) == (rv.EXIT_USAGE, '') and 'holds a restore marker' in err and f'uid {OTHER}' in err
	assert tree(f'{job.monitor}/proj') == before and asides(job.monitor, 'proj') == []


def test_resume_never_follows_a_symlink_where_a_folder_goes(job, tmp_path, capsys):
	seed_monitor(job, {'proj/a.txt': 'a', 'proj/sub/b.txt': 'b', 'proj/sub/deeper/c.txt': 'c', 'proj/plain/d.txt': 'd', 'proj/theirs/e.txt': 'e'})
	run_backup(job)
	write_rule(job)
	v0 = versions(job)[0]
	out = destination(tmp_path)
	target = os.path.join(out, 'proj')
	marker = mark(target, job, 'proj', v0.name)
	elsewhere = destination(tmp_path, 'elsewhere')
	os.symlink(elsewhere, os.path.join(target, 'sub'))
	with open(os.path.join(target, 'plain'), 'w', encoding='utf-8') as f:
		f.write('a file where a folder goes')
	if ROOT:
		os.mkdir(os.path.join(target, 'theirs'))
		os.chown(os.path.join(target, 'theirs'), OTHER, OTHER)
	code, stdout, err = restore(tmp_path, capsys, f'{job.monitor}/proj', out, '--version', '0')
	assert code == rv.EXIT_COMMAND_FAILED and 'Traceback' not in err
	failed = {line.partition(': ')[0]: line.partition(': ')[2] for line in stdout.split('\n') if line.startswith('FAILED ')}
	assert set(failed) == {'FAILED proj/sub', 'FAILED proj/plain'} | ({'FAILED proj/theirs'} if ROOT else set())
	assert 'symlink' in failed['FAILED proj/sub'] and 'nothing in it' in failed['FAILED proj/sub']
	if ROOT:
		assert f'uid {OTHER}' in failed['FAILED proj/theirs']
		assert os.listdir(os.path.join(target, 'theirs')) == []
	# never followed nor written through, and nothing of what was in the way is replaced
	assert os.listdir(elsewhere) == []
	assert os.readlink(os.path.join(target, 'sub')) == elsewhere
	assert tree(target)['plain'] == 'a file where a folder goes'
	assert tree(target)['a.txt'] == 'a'
	assert os.path.isfile(marker) and stat.S_IMODE(os.lstat(target).st_mode) == 0o700


def test_resume_removes_partial_files_a_killed_run_left(job, tmp_path, capsys):
	seed_monitor(job, {'proj/a.txt': 'a', 'proj/sub/b.txt': 'b'})
	run_backup(job)
	write_rule(job)
	out = destination(tmp_path)
	target = os.path.join(out, 'proj')
	mark(target, job, 'proj', versions(job)[0].name)
	os.mkdir(os.path.join(target, 'sub'))
	for folder in (target, os.path.join(target, 'sub')):
		with open(rv.partial_copy_path(os.path.join(folder, 'x')), 'w', encoding='utf-8') as f:
			f.write('half')
	assert len(partial_files(out)) == 2
	code, stdout, err = restore(tmp_path, capsys, f'{job.monitor}/proj', out, '--version', '0')
	assert (code, err) == (0, '')
	assert partial_files(out) == []
	assert tree(target) == {'a.txt': 'a', 'sub/': None, 'sub/b.txt': 'b'}


def test_resume_replaces_what_is_not_as_restored(job, tmp_path, capsys, monkeypatch):
	files = twenty_files(job)
	out = destination(tmp_path)
	target = os.path.join(out, 'proj')
	assert interrupted(tmp_path, capsys, monkeypatch, f'{job.monitor}/proj', out, '--version', '0')[0] == rv.EXIT_COMMAND_FAILED
	first = inodes(target)
	changed, linked, *same = sorted(first)
	# the same contents and times, but not as the restore left them
	if ROOT:
		os.chown(os.path.join(target, changed), OTHER, OTHER)
	else:
		os.chmod(os.path.join(target, changed), 0o600)
	os.remove(os.path.join(target, linked))
	os.symlink(files[linked], os.path.join(target, linked))
	code, stdout, err = restore(tmp_path, capsys, f'{job.monitor}/proj', out, '--version', '0')
	assert (code, err) == (0, '')
	assert f'keeping {len(same)} already there' in stdout
	assert tree(target) == files
	after = inodes(target)
	assert after[changed] != first[changed]
	assert {rel: after[rel] for rel in same} == {rel: first[rel] for rel in same}
	for rel in files:
		assert metadata(os.path.join(target, rel)) == metadata(os.path.join(version_path(job, 0), 'proj', rel)), rel


def test_a_backed_up_marker_is_not_restored(job, tmp_path, capsys):
	# an in-place restore under way when the daemon took a version
	planted = '{"job": "job", "path": "proj", "version": "V9"}'
	seed_monitor(job, {'proj/a.txt': 'a', f'proj/{rv.RESTORE_MARKER_NAME}': planted, f'proj/sub/{rv.RESTORE_MARKER_NAME}': planted, 'proj/sub/b.txt': 'b'})
	run_backup(job)
	write_rule(job)
	out = destination(tmp_path)
	code, stdout, err = restore(tmp_path, capsys, f'{job.monitor}/proj', out, '--version', '0')
	assert code == 0
	# at any depth: an in-place restore of a folder inside it may have been under way too
	warnings = [f'WARNING proj/{rv.RESTORE_MARKER_NAME}: not restored: it is the marker of a restore under way when this version was taken',
		f'WARNING proj/sub/{rv.RESTORE_MARKER_NAME}: not restored: it is the marker of a restore under way when this version was taken']
	assert sorted(stdout.split('\n')[1:3]) == warnings
	# each said as it happened, too
	assert sorted(err.rstrip('\n').split('\n')) == warnings
	assert tree(os.path.join(out, 'proj')) == {'a.txt': 'a', 'sub/': None, 'sub/b.txt': 'b'}


def test_in_place_refuses_a_folder_others_could_change(job, tmp_path, capsys):
	seed_monitor(job, {'proj/a.txt': 'a', 'proj/sub/b.txt': 'b'})
	run_backup(job)
	write_rule(job)
	write(job, 'proj/a.txt', 'live')
	proj = f'{job.monitor}/proj'

	def refused(path, folder):
		before = tree(job.monitor)
		code, stdout, err = restore(tmp_path, capsys, path, '--in-place', '--version', '0')
		assert (code, stdout) == (rv.EXIT_USAGE, ''), path
		assert folder in err, err
		assert tree(job.monitor) == before
	os.chmod(proj, 0o777)
	refused(f'{proj}/a.txt', proj)
	os.chmod(proj, 0o755)
	if ROOT:
		os.chown(proj, OTHER, OTHER)
		refused(f'{proj}/a.txt', proj)
		refused(f'{proj}/sub', proj)
		os.chown(proj, 0, 0)
	# a symlink on the way that leads elsewhere now: never written through
	elsewhere = destination(tmp_path, 'elsewhere')
	os.rename(f'{proj}/sub', f'{elsewhere}/sub')
	os.symlink(elsewhere, f'{proj}/sub')
	before = tree(elsewhere)
	refused(f'{proj}/sub/b.txt', f'{proj}/sub')
	assert tree(elsewhere) == before
	# the whole job: the folder holding the monitored path
	shutil.rmtree(job.monitor)
	os.mkdir(job.monitor)
	mode = stat.S_IMODE(os.lstat(tmp_path).st_mode)
	os.chmod(tmp_path, 0o777)
	try:
		refused(job.monitor, str(tmp_path))
	finally:
		os.chmod(tmp_path, mode)
	assert os.listdir(job.monitor) == []


def test_in_place_root_is_private_while_restoring(job, tmp_path, capsys, monkeypatch):
	seed_monitor(job, {'a.txt': 'a', 'd/b.txt': 'b', 'd/c.txt': 'c'})
	os.chmod(job.monitor, 0o751)
	if ROOT:
		os.chown(job.monitor, OTHER, OTHER)
	run_backup(job)
	write_rule(job)
	held = version_path(job, 0)
	# a replaced disk: its root empty, root's own
	shutil.rmtree(job.monitor)
	os.mkdir(job.monitor, 0o755)
	marker = os.path.join(job.monitor, rv.RESTORE_MARKER_NAME)
	seen = []
	cp_af_copy_path = rv.cp_af_copy_path

	def watching(*args, **kwargs):
		seen.append((stat.S_IMODE(os.lstat(job.monitor).st_mode), stat.S_IMODE(os.lstat(marker).st_mode)))
		return cp_af_copy_path(*args, **kwargs)
	monkeypatch.setattr(rv, 'cp_af_copy_path', watching)
	code, stdout, err = restore(tmp_path, capsys, job.monitor, '--in-place', '--version', '0', '--yes')
	assert code == 0 and err.startswith('Restoring the whole job into ')
	# private while it fills, marked before the first copy; the monitored root's of the version once complete
	assert seen and set(seen) == {(0o700, 0o600)}
	assert metadata(job.monitor) == kept_root_metadata(held)
	assert stat.S_IMODE(os.lstat(job.monitor).st_mode) == 0o751 and (not ROOT or os.lstat(job.monitor).st_uid == OTHER)
	assert tree(job.monitor) == {'a.txt': 'a', 'd/': None, 'd/b.txt': 'b', 'd/c.txt': 'c'}
	# when anything a run again may fix fails it stays private, and says so
	monkeypatch.setattr(rv, 'cp_af_copy_path', cp_af_copy_path)
	shutil.rmtree(job.monitor)
	os.mkdir(job.monitor, 0o755)
	copy_command = rv.copy_command
	monkeypatch.setattr(rv, 'copy_command', lambda source, dest: ['false'] if source.endswith('c.txt') else copy_command(source, dest))
	code, stdout, err = restore(tmp_path, capsys, job.monitor, '--in-place', '--version', '0', '--yes')
	assert code == rv.EXIT_COMMAND_FAILED
	assert stdout.endswith(f'{until_then(job.monitor)}\n')
	assert stat.S_IMODE(os.lstat(job.monitor).st_mode) == 0o700 and os.lstat(job.monitor).st_uid == os.geteuid()
	assert os.path.isfile(marker)
	# no longer empty, but holding this restore's own unfinished output: picked up
	monkeypatch.setattr(rv, 'copy_command', copy_command)
	code, stdout, err = restore(tmp_path, capsys, job.monitor, '--in-place', '--version', '0', '--yes')
	assert code == 0 and err.startswith('Restoring the whole job into ')
	assert stdout == f'Restored 3 entries ({rv.show_size(1)}) from V0 to {job.monitor}, keeping 2 already there\n'
	assert tree(job.monitor) == {'a.txt': 'a', 'd/': None, 'd/b.txt': 'b', 'd/c.txt': 'c'}
	assert metadata(job.monitor) == kept_root_metadata(held)


def test_one_run_of_a_restore_at_a_time(job, tmp_path, capsys, monkeypatch):
	files = twenty_files(job)
	if ROOT:
		os.chown(f'{job.monitor}/proj', OTHER, OTHER)
	monkeypatch.setattr(rv, 'RESTORE_COPY_BATCH', 5)
	out = destination(tmp_path)
	target = os.path.join(out, 'proj')
	marker = os.path.join(target, rv.RESTORE_MARKER_NAME)
	finish_restore_copies = rv.finish_restore_copies
	second = []

	def again(pending, *rest):
		if not second:
			second.append('started')
			# the same restore started again while this one fills its target: it finds the marker
			second.append(restore(tmp_path, capsys, f'{job.monitor}/proj', out, '--version', '0'))
			second.append((os.path.isfile(marker), os.lstat(target).st_uid, stat.S_IMODE(os.lstat(target).st_mode)))
		return finish_restore_copies(pending, *rest)
	monkeypatch.setattr(rv, 'finish_restore_copies', again)
	code, stdout, err = restore(tmp_path, capsys, f'{job.monitor}/proj', out, '--version', '0')
	_, (second_code, second_out, second_err), left = second
	assert (second_code, second_out) == (rv.EXIT_USAGE, '')
	assert f'{target}: another run of this restore, or another program, holds a lock on it (lslocks names the program)' in second_err
	# it picked nothing up: the first run's marker and private target are as they were
	assert left == (True, os.geteuid(), 0o700)
	assert (code, err) == (0, '')
	assert tree(target) == files and metadata(target) == metadata(os.path.join(version_path(job, 0), 'proj'))
	# in place, a target just made and not marked yet is not moved aside by another run either
	monkeypatch.setattr(rv, 'finish_restore_copies', finish_restore_copies)
	write(job, 'proj/f00.txt', 'edited')
	live = f'{job.monitor}/proj'
	write_restore_marker = rv.write_restore_marker
	during = []

	def racing(*args, **kwargs):
		if not during:
			during.append('started')
			during.append(restore(tmp_path, capsys, live, '--in-place', '--version', '0'))
		return write_restore_marker(*args, **kwargs)
	monkeypatch.setattr(rv, 'write_restore_marker', racing)
	code, stdout, err = restore(tmp_path, capsys, live, '--in-place', '--version', '0')
	_, (racing_code, racing_out, racing_err) = during
	assert (racing_code, racing_out) == (rv.EXIT_USAGE, '') and 'another run of this restore, or another program, holds a lock on it (lslocks names the program)' in racing_err
	assert (code, err) == (0, '')
	[aside] = asides(job.monitor, 'proj')
	assert tree(live) == files and tree(os.path.join(job.monitor, aside))['f00.txt'] == 'edited'


def test_accept_keeps_a_failed_restore_as_it_is(job, tmp_path, capsys, monkeypatch):
	seed_monitor(job, {'proj/a.txt': 'a', 'proj/b.txt': 'b', 'proj/sub/c.txt': 'c', 'proj/sub/deeper/d.txt': 'd'})
	os.chmod(f'{job.monitor}/proj/sub', 0o751)
	os.chmod(f'{job.monitor}/proj/sub/deeper', 0o2770)
	if ROOT:
		os.chown(f'{job.monitor}/proj', OTHER, OTHER)
		os.chown(f'{job.monitor}/proj/sub/deeper', OTHER, 0)
	run_backup(job)
	write(job, 'proj/a.txt', 'a1')
	backup(job, ('proj/a.txt', 'modify'))
	write_rule(job)
	# gone for good: every re-run fails on it
	os.remove(os.path.join(version_path(job, 1), 'proj/b.txt'))
	out = destination(tmp_path)
	target = os.path.join(out, 'proj')
	marker = os.path.join(target, rv.RESTORE_MARKER_NAME)
	code, stdout, _ = restore(tmp_path, capsys, f'{job.monitor}/proj', out, '--version', '0')
	assert code == rv.EXIT_COMMAND_FAILED
	# the two ways out, and never removing the marker by hand
	assert stdout.rstrip('\n').split('\n')[-1] == f'1 failed: run the same restore again to retry them, or again with --accept to keep the result as it is. {until_then(target)}'
	assert 'remove' not in stdout
	before = inodes(target)
	copies = []
	monkeypatch.setattr(rv, 'copy_command', lambda *args: copies.append(args) or ['false'])
	handed = watch_folder_meta(monkeypatch, marker)
	code, stdout, err = restore(tmp_path, capsys, f'{job.monitor}/proj', out, '--version', '0', '--accept')
	assert (code, err) == (0, '')
	assert stdout == f'Kept {target} as it is, restored from V0: gave 3 folders their own metadata, copied nothing\n'
	# nothing copied; each folder handed over deepest first, the target last and after the marker went
	assert copies == [] and inodes(target) == before
	assert handed == [(os.path.join(target, 'sub/deeper'), True), (os.path.join(target, 'sub'), True), (target, False)]
	assert tree(target) == {'a.txt': 'a', 'sub/': None, 'sub/c.txt': 'c', 'sub/deeper/': None, 'sub/deeper/d.txt': 'd'}
	for rel in ('', 'sub', 'sub/deeper'):
		assert metadata(os.path.join(target, rel)) == metadata(os.path.realpath(os.path.join(version_path(job, 0), 'proj', rel))), rel
	# accepted: nothing more to keep
	code, stdout, err = restore(tmp_path, capsys, f'{job.monitor}/proj', out, '--version', '0', '--accept')
	assert (code, stdout) == (rv.EXIT_USAGE, '') and 'no unfinished restore' in err and '--accept' in err


def test_accept_needs_an_unfinished_restore(job, tmp_path, capsys):
	seed_monitor(job, {'proj/a.txt': 'a'})
	run_backup(job)
	write(job, 'proj/a.txt', 'a1')
	backup(job, ('proj/a.txt', 'modify'))
	write_rule(job)
	out = destination(tmp_path)
	code, stdout, err = restore(tmp_path, capsys, f'{job.monitor}/proj', out, '--version', '0', '--accept')
	assert (code, stdout) == (rv.EXIT_USAGE, '') and 'no unfinished restore' in err
	assert os.listdir(out) == []
	# in place, what is there is neither moved aside nor changed
	before = tree(job.monitor), metadata(f'{job.monitor}/proj')
	code, stdout, err = restore(tmp_path, capsys, f'{job.monitor}/proj', '--in-place', '--version', '0', '--accept')
	assert (code, stdout) == (rv.EXIT_USAGE, '') and 'no unfinished restore' in err
	assert (tree(job.monitor), metadata(f'{job.monitor}/proj')) == before
	# the marker of another version is refused as a re-run refuses it
	v1 = versions(job)[1]
	mark(os.path.join(out, 'proj'), job, 'proj', v1.name)
	code, _, err = restore(tmp_path, capsys, f'{job.monitor}/proj', out, '--version', '0', '--accept')
	assert code == rv.EXIT_USAGE and v1.name in err
	assert os.path.isfile(os.path.join(out, 'proj', rv.RESTORE_MARKER_NAME))


def test_in_place_root_shows_the_disk_and_refuses_too_little_space(job, frozen_disk, tmp_path, capsys, monkeypatch):
	seed_monitor(job, {'a.txt': 'a' * 5000})
	run_backup(job)
	write_rule(job)
	os.remove(f'{job.monitor}/a.txt')
	version = versions(job)[0]
	# which disk it goes on, as the mount table has it: an empty mount point shows the disk under it
	mount_point, source = rv.mount_holding(rv.current_mount_table(), job.monitor)
	monkeypatch.setattr(sys, 'stdin', Terminal('n\n'))
	code, stdout, err = restore(tmp_path, capsys, job.monitor, '--in-place', '--version', '0')
	assert code == rv.EXIT_COMMAND_FAILED and 'Cancelled' in err
	assert err == f'{disk_line(job.monitor, version)}\nContinue? [y/N] Cancelled\n' and stdout == ''
	assert f'mounted at {mount_point} ({source})' in err
	assert os.listdir(job.monitor) == []
	# less free space there than the version took in the vault
	statvfs = os.statvfs
	small = os.statvfs_result((4096, 1024, 100, 10, 1, 100, 50, 50, 0, 255))
	monkeypatch.setattr(os, 'statvfs', lambda path: small if os.fspath(path) == job.monitor else statvfs(path))
	code, stdout, err = restore(tmp_path, capsys, job.monitor, '--in-place', '--version', '0', '--yes')
	assert (code, stdout) == (rv.EXIT_USAGE, '')
	assert rv.show_size(1024) in err and rv.show_size(version.size) in err and mount_point in err
	assert os.listdir(job.monitor) == []


def test_in_place_root_weighs_free_space_against_the_whole_tree(job, tmp_path, capsys, monkeypatch):
	# V1, the newest, holds the whole tree, V0 only what V1 changed
	seed_monitor(job, {'big.txt': 'a' * 200000, 'small.txt': 's'})
	run_backup(job)
	write(job, 'small.txt', 's2')
	backup(job, ('small.txt', 'modify'))
	write_rule(job)
	for rel in ('big.txt', 'small.txt'):
		os.remove(f'{job.monitor}/{rel}')
	v0, v1 = versions(job)
	assert v0.size < v1.size
	mount_point, source = rv.mount_holding(rv.current_mount_table(), job.monitor)
	statvfs = os.statvfs
	def free_space(free):
		result = os.statvfs_result((4096, 1, free, free, free, 100, 50, 50, 0, 255))
		monkeypatch.setattr(os, 'statvfs', lambda path: result if os.fspath(path) == job.monitor else statvfs(path))
		return (f'Restoring the whole job into {job.monitor} from V0 of {rv.show_version_time(v0)}, on the filesystem mounted at {mount_point} ({source}): '
			f'{rv.show_size(free)} free, V0 to V1 took {rv.show_size(v0.size + v1.size)} in the vault')
	# room for what V0 kept, but not for the tree the newest version holds
	free_space(v1.size - 1)
	code, stdout, err = restore(tmp_path, capsys, job.monitor, '--in-place', '--version', '0', '--yes')
	assert (code, stdout) == (rv.EXIT_USAGE, '')
	assert rv.show_size(v1.size - 1) in err and rv.show_size(v1.size) in err and 'V1' in err and mount_point in err
	assert os.listdir(job.monitor) == []
	# room for the newest version's tree, but not for every version from V0 up
	shown_disk = free_space(v1.size)
	monkeypatch.setattr(sys, 'stdin', Terminal('n\n'))
	code, stdout, err = restore(tmp_path, capsys, job.monitor, '--in-place', '--version', '0')
	assert code == rv.EXIT_COMMAND_FAILED and 'Cancelled' in err
	assert err == f'{shown_disk}\nV0 may not fit: its files can come from any of V0 to V1, more than the free space\nContinue? [y/N] Cancelled\n' and stdout == ''
	shown_disk = free_space(v0.size + v1.size)
	code, stdout, err = restore(tmp_path, capsys, job.monitor, '--in-place', '--version', '0', '--yes')
	assert code == 0 and err.startswith('Restoring the whole job into ')
	assert err.startswith(shown_disk + '\n') and stdout.startswith('Restored ')
	assert tree(job.monitor) == {'big.txt': 'a' * 200000, 'small.txt': 's'}


@pytest.mark.parametrize('case', ['a_sparse_file_that_fits', 'a_file_that_does_not_fit', 'files_that_cannot_be_looked_at'])
def test_in_place_root_counts_what_the_newest_versions_files_take_where_its_name_would_refuse(case, job, tmp_path, capsys, monkeypatch):
	# FAILS: [a_sparse_file_that_fits] 0.56.3 refuses, exit 2: the version's name counts the file by its length, 64 MiB, more than the 16 MiB free, though the copy takes 1 MiB. Now what
	# the files take decides the refusal; the warning that it may not fit goes on being judged by the recorded sizes (fails on a draft of round 0.56.4, which said the files' take in
	# place of them and no warning). [the other two] refused as before, with what the files take, or, where that cannot be told, the size in the name
	seed_monitor(job, {'small.txt': 's'})
	with open(f'{job.monitor}/image', 'wb') as f:
		f.write(os.urandom((24 if case == 'a_file_that_does_not_fit' else 1) << 20))
		f.truncate((24 if case == 'a_file_that_does_not_fit' else 64) << 20)
	run_backup(job)
	write_rule(job)
	(version,) = versions(job)
	assert version.size > 16 << 20
	for name in os.listdir(job.monitor):
		os.unlink(f'{job.monitor}/{name}')
	taken = rv.tree_usage(version.path)[0]
	if case == 'files_that_cannot_be_looked_at':
		walk = rv.iter_version_entries

		def unlisted(job_vault, number, rel, refused = (), errors = None):
			entries = walk(job_vault, number, rel, refused, errors)
			yield next(entries)
			if errors is not None:
				errors.append((rel, PermissionError(errno.EACCES, os.strerror(errno.EACCES), version.path)))
		monkeypatch.setattr(rv, 'iter_version_entries', unlisted)
	statvfs = os.statvfs
	small = os.statvfs_result((4096, 4096, 1 << 20, 4096, 4096, 100, 50, 50, 0, 255))
	monkeypatch.setattr(os, 'statvfs', lambda path: small if os.fspath(path) == job.monitor else statvfs(path))
	code, stdout, err = restore(tmp_path, capsys, job.monitor, '--in-place', '--version', '0', '--yes')
	if case == 'a_sparse_file_that_fits':
		assert code == 0 and err.endswith(f': {rv.show_size(16 << 20)} free, V0 took {rv.show_size(version.size)} in the vault\n'
			'V0 may not fit: its files can come from any of V0, more than the free space\n'), (code, stdout, err)
		assert taken < 2 << 20 and os.lstat(f'{job.monitor}/image').st_size == 64 << 20
	else:
		size = taken if case == 'a_file_that_does_not_fit' else version.size
		assert (code, stdout) == (rv.EXIT_USAGE, '') and f'less than the {rv.show_size(size)} the newest kept version, V0, takes in the vault' in err, (code, stdout, err)
		assert os.listdir(job.monitor) == []


def test_a_picked_up_whole_job_restore_skips_the_free_space_checks(job, tmp_path, capsys, monkeypatch):
	seed_monitor(job, {'a.txt': 'a' * 20000, 'b.txt': 'b'})
	run_backup(job)
	write_rule(job)
	version = versions(job)[0]
	assert version.size > 1024
	shutil.rmtree(job.monitor)
	# less free space than the version took, as part of it is already in place
	statvfs = os.statvfs
	small = os.statvfs_result((4096, 1, 1, 1, 1, 100, 50, 50, 0, 255))
	monkeypatch.setattr(os, 'statvfs', lambda path: small if os.fspath(path) == job.monitor else statvfs(path))
	# nothing in place: refused
	os.mkdir(job.monitor)
	code, stdout, err = restore(tmp_path, capsys, job.monitor, '--in-place', '--version', '0', '--yes')
	assert (code, stdout) == (rv.EXIT_USAGE, '') and 'Not restoring the whole job' in err
	# its own unfinished output there: picked up, with neither the refusal nor the warning that it may not fit
	os.rmdir(job.monitor)
	mark(job.monitor, job, '', version.name)
	code, stdout, err = restore(tmp_path, capsys, job.monitor, '--in-place', '--version', '0', '--yes')
	assert code == 0, err
	assert err.startswith('Restoring the whole job into ') and 'may not fit' not in err and 'Not restoring' not in err
	assert tree(job.monitor) == {'a.txt': 'a' * 20000, 'b.txt': 'b'}


def test_resume_never_replaces_a_folder_where_a_file_goes(job, tmp_path, capsys):
	seed_monitor(job, {'proj/a.txt': 'a', 'proj/b.txt': 'b'})
	run_backup(job)
	write_rule(job)
	out = destination(tmp_path)
	target = os.path.join(out, 'proj')
	marker = mark(target, job, 'proj', versions(job)[0].name)
	os.makedirs(os.path.join(target, 'a.txt', 'inside'))
	with open(os.path.join(target, 'a.txt', 'inside', 'keep.txt'), 'w', encoding='utf-8') as f:
		f.write('kept')
	code, stdout, err = restore(tmp_path, capsys, f'{job.monitor}/proj', out, '--version', '0')
	assert code == rv.EXIT_COMMAND_FAILED and 'Traceback' not in err
	assert 'FAILED proj/a.txt: a folder is in its place, which is left as it is' in stdout.split('\n')
	assert tree(os.path.join(target, 'a.txt')) == {'inside/': None, 'inside/keep.txt': 'kept'}
	assert tree(target)['b.txt'] == 'b' and os.path.isfile(marker)


def xattr_support(tmp_path):
	probe = tmp_path / 'xattr-probe'
	probe.write_text('x')
	try:
		os.setxattr(probe, 'user.probe', b'1')
	except OSError:
		pytest.skip('no user xattrs here')


def test_already_restored_compares_extended_attributes(tmp_path):
	xattr_support(tmp_path)
	source, dest = tmp_path / 'source', tmp_path / 'dest'
	for path in (source, dest):
		path.write_text('same')
		os.chmod(path, 0o640)
		os.utime(path, ns=(1_600_000_000_000_000_000, 1_600_000_000_000_000_000))
	assert rv.already_restored(str(source), str(dest))
	os.setxattr(source, 'user.note', b'one')
	assert not rv.already_restored(str(source), str(dest))
	os.setxattr(dest, 'user.note', b'two')
	assert not rv.already_restored(str(source), str(dest))
	os.setxattr(dest, 'user.note', b'one')
	assert rv.already_restored(str(source), str(dest))


def test_a_marker_records_entries_whose_metadata_could_not_be_set(tmp_path):
	target = tmp_path / 'target'
	target.mkdir()
	os.chmod(target, 0o700)
	class Version:
		name = 'v0'
	rels = [f'proj/f{number}' for number in range(1500)] + ['proj/\udce9']
	rv.write_restore_marker(str(target), 'job', 'proj', Version, rels)
	marker = rv.read_restore_marker(str(target))
	assert marker['unset'] == rels[:rv.RESTORE_MARKER_UNSET_LIMIT] and len(marker['unset']) == 1000
	rv.write_restore_marker(str(target), 'job', 'proj', Version, ['proj/\udce9'])
	assert rv.read_restore_marker(str(target))['unset'] == ['proj/\udce9']
	# none recorded: the marker is what it was
	rv.write_restore_marker(str(target), 'job', 'proj', Version)
	assert rv.read_restore_marker(str(target)) == {'job': 'job', 'path': 'proj', 'version': 'v0'}


def test_a_resumed_run_reports_kept_entries_whose_metadata_the_earlier_run_could_not_set(job, tmp_path, capsys, monkeypatch):
	seed_monitor(job, {'proj/a.txt': 'a', 'proj/bad.txt': 'b', 'proj/meta.txt': 'm'})
	run_backup(job)
	write_rule(job)
	copy_command = rv.copy_command

	def failing(source_path, dest_path):
		if source_path.endswith('bad.txt'):
			return ['sh', '-c', f'echo "cp: error reading \'{source_path}\': Input/output error" >&2; exit 1']
		if source_path.endswith('meta.txt'):
			return ['sh', '-c', f'cp -a "{source_path}" "{dest_path}" && echo "cp: failed to preserve ownership for \'{dest_path}\': Operation not permitted" >&2; exit 1']
		return copy_command(source_path, dest_path)
	monkeypatch.setattr(rv, 'copy_command', failing)
	out = destination(tmp_path)
	target = os.path.join(out, 'proj')
	code, stdout, err = restore(tmp_path, capsys, f'{job.monitor}/proj', out, '--version', '0')
	assert code == rv.EXIT_COMMAND_FAILED
	assert 'WARNING proj/meta.txt: copied without all of its metadata' in err
	assert rv.read_restore_marker(target)['unset'] == ['proj/meta.txt']
	# the second run copies what failed; meta.txt is kept, and its warning comes back
	monkeypatch.setattr(rv, 'copy_command', copy_command)
	code, stdout, err = restore(tmp_path, capsys, f'{job.monitor}/proj', out, '--version', '0')
	assert code == 0
	assert 'keeping 2 already there' in stdout
	warning = 'WARNING proj/meta.txt: kept as an earlier run restored it, which could not set all of its metadata'
	assert warning in stdout and err == warning + '\n'


def test_resume_recopies_a_kept_file_whose_xattrs_differ(job, tmp_path, capsys, monkeypatch):
	xattr_support(tmp_path)
	seed_monitor(job, {'proj/a.txt': 'a', 'proj/b.txt': 'b'})
	os.setxattr(f'{job.monitor}/proj/a.txt', 'user.note', b'kept')
	run_backup(job)
	write_rule(job)
	out = destination(tmp_path)
	target = os.path.join(out, 'proj')
	copy_command = rv.copy_command
	monkeypatch.setattr(rv, 'copy_command', lambda source, dest: ['false'] if source.endswith('b.txt') else copy_command(source, dest))
	code, stdout, err = restore(tmp_path, capsys, f'{job.monitor}/proj', out, '--version', '0')
	assert code == rv.EXIT_COMMAND_FAILED
	monkeypatch.setattr(rv, 'copy_command', copy_command)
	os.removexattr(os.path.join(target, 'a.txt'), 'user.note')
	code, stdout, err = restore(tmp_path, capsys, f'{job.monitor}/proj', out, '--version', '0')
	assert (code, err) == (0, '')
	# a.txt was copied again, not kept
	assert os.getxattr(os.path.join(target, 'a.txt'), 'user.note') == b'kept'
	assert 'keeping' not in stdout


def test_the_claim_looks_at_the_marker_again_under_the_lock(job, tmp_path, capsys, monkeypatch):
	files = twenty_files(job)
	out = destination(tmp_path)
	target = os.path.join(out, 'proj')
	marker = mark(target, job, 'proj', versions(job)[0].name)
	lock_restore_target = rv.lock_restore_target

	def finishing(fd, path):
		lock_restore_target(fd, path)
		# the run that held it finished, handing the folder over with its own mode, before this one got the lock
		os.unlink(marker)
		os.fchmod(fd, 0o755)
	monkeypatch.setattr(rv, 'lock_restore_target', finishing)
	code, stdout, err = restore(tmp_path, capsys, f'{job.monitor}/proj', out, '--version', '0')
	assert code == rv.EXIT_USAGE and 'no longer holds an unfinished restore' in err
	# refused before the claim made it private
	assert stat.S_IMODE(os.lstat(target).st_mode) == 0o755
	assert os.listdir(target) == []


def test_accept_without_a_marker_is_nothing_to_accept_and_moves_nothing(job, tmp_path, capsys, monkeypatch):
	twenty_files(job)
	target = f'{job.monitor}/proj'
	code, stdout, err = restore(tmp_path, capsys, target, '--in-place', '--version', '0', '--accept')
	assert (code, stdout) == (rv.EXIT_USAGE, '') and 'holds no unfinished restore to keep' in err
	assert asides(job.monitor, 'proj') == []
	# the marker goes between two looks at it: nothing is moved aside, whichever look it is
	version = versions(job)[0]
	for vanishing_look in (1, 2, 3, 4):
		shutil.rmtree(target)
		marker = mark(target, job, 'proj', version.name)
		looks = []
		read_restore_marker = rv.read_restore_marker

		def vanishing(path, read_restore_marker=read_restore_marker, marker=marker, looks=looks, vanishing_look=vanishing_look):
			found = read_restore_marker(path)
			looks.append(path)
			if len(looks) == vanishing_look and found is not None:
				os.unlink(marker)
			return found
		monkeypatch.setattr(rv, 'read_restore_marker', vanishing)
		code, stdout, err = restore(tmp_path, capsys, target, '--in-place', '--version', '0', '--accept')
		monkeypatch.setattr(rv, 'read_restore_marker', read_restore_marker)
		assert asides(job.monitor, 'proj') == [], vanishing_look
		assert os.path.isdir(target)


def test_a_stop_while_handing_folders_over_points_at_accept(job, tmp_path, capsys, monkeypatch):
	if not ROOT:
		pytest.skip('needs another uid to own folders')
	seed_monitor(job, {'proj/a.txt': 'a', 'proj/sub/b.txt': 'b', 'proj/sub/deeper/c.txt': 'c'})
	for folder in ('proj/sub', 'proj/sub/deeper'):
		os.chown(f'{job.monitor}/{folder}', OTHER, OTHER)
	run_backup(job)
	write_rule(job)
	restore_folder_meta = rv.restore_folder_meta

	def stopping(source, dest, **kwargs):
		rv.RESTORE_STOP.set()
		return restore_folder_meta(source, dest, **kwargs)
	monkeypatch.setattr(rv, 'restore_folder_meta', stopping)
	out = destination(tmp_path)
	target = os.path.join(out, 'proj')
	code, stdout, err = restore(tmp_path, capsys, f'{job.monitor}/proj', out, '--version', '0')
	monkeypatch.setattr(rv, 'restore_folder_meta', restore_folder_meta)
	assert code == rv.EXIT_COMMAND_FAILED
	assert 'the restore was stopped; finish it by running the same restore again with --accept' in err and 'run the same restore again' not in err
	assert os.lstat(os.path.join(target, 'sub/deeper')).st_uid == OTHER
	# running it again refuses the folders already handed over; --accept finishes it
	code, stdout, err = restore(tmp_path, capsys, f'{job.monitor}/proj', out, '--version', '0', '--accept')
	assert code == 0
	assert not os.path.lexists(os.path.join(target, rv.RESTORE_MARKER_NAME))
	assert metadata(target) == metadata(os.path.join(version_path(job, 0), 'proj'))


@pytest.mark.parametrize('stop', ['SIGINT', 'SIGTERM', 'SIGHUP'])
@pytest.mark.parametrize('place', ['in_the_walk', 'at_a_folder', 'at_the_target'])
def test_a_stop_of_accept_can_be_finished_by_accept(place, stop, job, tmp_path, capsys, monkeypatch):
	# FAILS: --accept left each signal its own way. SIGTERM and SIGHUP ended it where it stood with no line, and any of the three at the target's step, after the marker's removal and before
	# the target's own metadata, left the folder 0700 with no marker: nothing for --accept to finish, and a folder in a plain run's way. A stop in its walk offered a plain run again too, which
	# refuses each folder that an earlier run gave to its owner
	class Ended(BaseException):
		'''What a signal's default does, which would end the test's process too.'''
	seed_monitor(job, {'proj/a.txt': 'a', 'proj/b.txt': 'b', 'proj/sub/c.txt': 'c'})
	os.chmod(f'{job.monitor}/proj', 0o751)
	run_backup(job)
	write(job, 'proj/b.txt', 'b1')
	backup(job, ('proj/b.txt', 'modify'))
	write_rule(job)
	os.remove(os.path.join(version_path(job, 1), 'proj/a.txt'))
	out = destination(tmp_path)
	target = os.path.join(out, 'proj')
	restoring = (f'{job.monitor}/proj', out, '--version', '0')
	assert restore(tmp_path, capsys, *restoring)[0] == rv.EXIT_COMMAND_FAILED and os.path.lexists(os.path.join(target, rv.RESTORE_MARKER_NAME))
	step, at = ('remove_stale_partials', target) if place == 'in_the_walk' else ('restore_folder_meta', target if place == 'at_the_target' else os.path.join(target, 'sub'))
	real, sent, sig = getattr(rv, step), [], getattr(signal, stop)
	def stepping(*args, **kwargs):
		if at in args and not sent:
			sent.append(stop)
			os.kill(os.getpid(), sig)
		return real(*args, **kwargs)
	def end(*_):
		raise Ended
	monkeypatch.setattr(rv, step, stepping)
	before = signal.signal(sig, signal.default_int_handler if stop == 'SIGINT' else end)
	try:
		code, stdout, err = restore(tmp_path, capsys, *restoring, '--accept')
		after = signal.getsignal(sig)
	finally:
		signal.signal(sig, before)
	assert sent == [stop] and after == (signal.default_int_handler if stop == 'SIGINT' else end)
	if place != 'at_the_target':
		# before the next folder's step
		line = f'Interrupted: the restore was stopped; finish it by running the same restore again with --accept. {until_then(target)}\n'
		assert (code, stdout, err) == (rv.EXIT_COMMAND_FAILED, '', line), err
		code, stdout, err = restore(tmp_path, capsys, *restoring, '--accept')
	assert (code, err) == (0, '') and stdout.startswith(f'Kept {target} as it is, restored from V0: '), (code, stdout, err)
	assert tree(target) == {'b.txt': 'b', 'sub/': None, 'sub/c.txt': 'c'}
	for rel in ('', 'sub'):
		assert metadata(os.path.join(target, rel)) == metadata(os.path.join(job.monitor, 'proj', rel)), rel


def test_a_marker_that_would_not_go_is_not_rewritten_into_a_folder_being_handed_over(job, tmp_path, capsys, monkeypatch):
	files = twenty_files(job)
	out = destination(tmp_path)
	target = os.path.join(out, 'proj')
	mark(target, job, 'proj', versions(job)[0].name)
	# an earlier run left f00.txt without all of its metadata: this one copies it afresh, so its marker would change
	rv.write_restore_marker(target, job.job_name, 'proj', versions(job)[0], ['proj/f00.txt'])
	marker = os.path.join(target, rv.RESTORE_MARKER_NAME)
	unlink, restore_folder_meta, write_restore_marker = os.unlink, rv.restore_folder_meta, rv.write_restore_marker
	written, handed = [], []
	def stuck(path, *args, **kwargs):
		if os.fspath(path) == marker:
			raise PermissionError(errno.EPERM, 'Operation not permitted', path)
		return unlink(path, *args, **kwargs)
	def stopped(source, dest, **kwargs):
		handed.append(dest)
		if dest == target:
			raise KeyboardInterrupt
		return restore_folder_meta(source, dest, **kwargs)
	monkeypatch.setattr(os, 'unlink', stuck)
	monkeypatch.setattr(rv, 'restore_folder_meta', stopped)
	monkeypatch.setattr(rv, 'write_restore_marker', lambda *args, **kwargs: written.append(len(handed)) or write_restore_marker(*args, **kwargs))
	restore(tmp_path, capsys, f'{job.monitor}/proj', out, '--version', '0')
	# only the claim and the sync after the copies wrote it, before anything was handed over
	assert written == [0, 0] and handed == [target]


def xattrs(path):
	return {name: os.getxattr(path, name, follow_symlinks=False) for name in os.listxattr(path, follow_symlinks=False)}


def own_xattrs_in(top):
	'''The trusted.reverberator.* names on top and every entry under it, by rel.'''
	found = {}
	for path, rel in [(top, '')] + [(path, rel) for path, rel, _ in rv.iter_tree_entries(top)]:
		names = [name for name in os.listxattr(path, follow_symlinks=False) if name.startswith('trusted.reverberator.')]
		if names:
			found[rel] = names
	return found


@root_only
def test_a_whole_job_restored_in_place_gets_its_top_folders_own_metadata(job, tmp_path, capsys):
	# each version folder stays root's 0755 folder of its own times, and keeps the monitored root's owner, mode, times
	# and xattrs of its batch (trusted.reverberator.root), so the job's top folder comes back as it was
	seed_monitor(job, {'a.txt': 'a', 'd/b.txt': 'b'})
	os.setxattr(job.monitor, 'user.top', b'v0')
	run_backup(job)
	v0_want = metadata(job.monitor), xattrs(job.monitor)
	write(job, 'n.txt', 'n')
	os.chmod(job.monitor, 0o750)
	if ROOT:
		os.chown(job.monitor, OTHER, OTHER)
	os.setxattr(job.monitor, 'user.top', b'v1')
	old = 1_000_000_000 * 10 ** 9
	os.utime(job.monitor, ns=(old, old))
	run_backup(job, rv.change_events_to_backup_entries(deque([rv.ChangeEvent(1.0, False, 'create', f'{job.monitor}/n.txt', None)]), job.monitor))
	write_rule(job)
	want = metadata(job.monitor), xattrs(job.monitor)
	assert want[1] == {'user.top': b'v1'}
	for number in (0, 1):
		st = os.lstat(version_path(job, number))
		assert (stat.S_IMODE(st.st_mode), st.st_uid, st.st_gid) == (0o755, os.geteuid(), os.getegid()) and st.st_mtime_ns != old
		assert list(xattrs(version_path(job, number))) == [rv.ROOT_META_XATTR]
	shutil.rmtree(job.monitor)
	os.mkdir(job.monitor, 0o755)
	code, stdout, err = restore(tmp_path, capsys, job.monitor, '--in-place', '--version', '1', '--yes')
	assert code == 0 and err.startswith('Restoring the whole job into ')
	assert tree(job.monitor) == {'a.txt': 'a', 'd/': None, 'd/b.txt': 'b', 'n.txt': 'n'}
	assert (metadata(job.monitor), xattrs(job.monitor)) == want and (not ROOT or os.lstat(job.monitor).st_uid == OTHER)
	assert stat.S_IMODE(os.lstat(job.monitor).st_mode) == 0o750 and os.lstat(job.monitor).st_mtime_ns == old
	assert own_xattrs_in(job.monitor) == {}
	# an older version gives the root's as of that version
	out = destination(tmp_path)
	code, stdout, err = restore(tmp_path, capsys, job.monitor + '/', out, '--version', '0')
	assert code == 0, err
	top = os.path.join(out, os.path.basename(job.monitor))
	assert (metadata(top), xattrs(top)) == v0_want
	assert own_xattrs_in(top) == {}


@root_only
def test_a_version_without_the_roots_metadata_restores_its_top_folder_as_0_53_did(job, tmp_path, capsys):
	# a version made before the root's metadata was kept on it (or where it could not be written): the job's top folder
	# gets the version folder's own owner, mode and times
	seed_monitor(job, {'a.txt': 'a'})
	os.chmod(job.monitor, 0o750)
	if ROOT:
		os.chown(job.monitor, OTHER, OTHER)
	run_backup(job)
	write_rule(job)
	version = version_path(job, 0)
	os.removexattr(version, rv.ROOT_META_XATTR)
	os.utime(version, ns=(10 ** 18, 10 ** 18))
	out = destination(tmp_path)
	code, stdout, err = restore(tmp_path, capsys, job.monitor + '/', out, '--version', '0')
	assert code == 0, err
	top = os.path.join(out, os.path.basename(job.monitor))
	assert metadata(top) == metadata(version) and xattrs(top) == {}
	assert stat.S_IMODE(os.lstat(top).st_mode) == 0o755 and os.lstat(top).st_uid == os.geteuid()


@root_only
def test_a_root_metadata_that_cannot_be_kept_is_one_error_and_the_version_falls_back(job, tmp_path, capsys, monkeypatch):
	seed_monitor(job, {'a.txt': 'a'})
	os.chmod(job.monitor, 0o750)
	real = os.setxattr
	def no_room(path, name, *args, **kwargs):
		if name == rv.ROOT_META_XATTR:
			raise OSError(errno.ENOSPC, os.strerror(errno.ENOSPC))
		return real(path, name, *args, **kwargs)
	monkeypatch.setattr(os, 'setxattr', no_room)
	lines = []
	logger = rv.backuperTeeLogToTl
	monkeypatch.setattr(rv, 'backuperTeeLogToTl', lambda *args, **kwargs: (lines.append((args, kwargs)), logger(*args, **kwargs))[1])
	run_backup(job)
	monkeypatch.setattr(os, 'setxattr', real)
	errors = [kwargs['message'] for args, kwargs in lines if kwargs.get('error') and 'Cannot keep the metadata' in kwargs.get('message', '')]
	assert len(errors) == 1 and 'No space left' in errors[0]
	version = version_path(job, 0)
	with pytest.raises(OSError):
		rv.load_root_meta(version)
	assert xattrs(version) == {}
	write_rule(job)
	out = destination(tmp_path)
	code, stdout, err = restore(tmp_path, capsys, job.monitor + '/', out, '--version', '0')
	assert code == 0, err
	assert metadata(os.path.join(out, os.path.basename(job.monitor))) == metadata(version)


@root_only
def test_a_vault_folder_holding_the_daemons_own_names_gives_them_only_as_a_monitored_folders_own(tmp_path):
	# a copy of a vault (rsync -aX) inside a monitored tree keeps trusted.reverberator.root: restored as a monitored folder
	# it is that folder's own, all its names; only a whole job's top folder is given the record and none of those names
	source, dest = tmp_path / 'held', tmp_path / 'made'
	source.mkdir()
	dest.mkdir()
	os.setxattr(source, 'user.k', b'1')
	os.setxattr(source, 'trusted.reverberator.other', b'x')
	record = rv.encode_root_meta(rv.RootMeta(os.geteuid(), os.getegid(), 0o700, 5, 6, {'user.r': b'2', 'trusted.reverberator.root': b'no'}))
	os.setxattr(source, rv.ROOT_META_XATTR, record)
	os.chmod(source, 0o755)
	assert rv.restore_folder_meta(str(source), str(dest)) is None
	assert xattrs(dest) == {'user.k': b'1', 'trusted.reverberator.other': b'x', rv.ROOT_META_XATTR: record}
	assert stat.S_IMODE(os.lstat(dest).st_mode) == 0o755
	# the top folder of a whole job: the record's metadata, the record's names but the daemon's
	dest2 = tmp_path / 'made2'
	dest2.mkdir()
	assert rv.restore_folder_meta(str(source), str(dest2), top=True) is None
	assert xattrs(dest2) == {'user.r': b'2'}
	st = os.lstat(dest2)
	assert (stat.S_IMODE(st.st_mode), st.st_mtime_ns) == (0o700, 6)


@root_only
def test_a_monitored_folder_holding_a_record_gets_it_back_as_its_own_on_restore(job, tmp_path, capsys):
	# job A monitors a tree that holds a copy of another job's vault: its version folder V5 keeps B's record
	seed_monitor(job, {'vaults/B/V5/f': 'x', 'keep': 'k'})
	v5 = os.path.join(job.monitor, 'vaults/B/V5')
	os.chmod(v5, 0o755)
	record = rv.encode_root_meta(rv.RootMeta(OTHER, OTHER, 0o700, 5, 6, {'user.r': b'2'}))
	os.setxattr(v5, rv.ROOT_META_XATTR, record)
	os.utime(v5, ns=(10 ** 18, 10 ** 18))
	own = metadata(v5), xattrs(v5)
	run_backup(job)
	write_rule(job)
	out = destination(tmp_path)
	code, stdout, err = restore(tmp_path, capsys, os.path.join(job.monitor, 'vaults'), out, '--version', '0')
	assert code == 0, err
	assert (metadata(os.path.join(out, 'vaults/B/V5')), xattrs(os.path.join(out, 'vaults/B/V5'))) == own
	# and a whole job restored in place
	shutil.rmtree(job.monitor)
	os.mkdir(job.monitor, 0o755)
	code, stdout, err = restore(tmp_path, capsys, job.monitor, '--in-place', '--version', '0', '--yes')
	assert code == 0, err
	assert (metadata(v5), xattrs(v5)) == own


@root_only
@pytest.mark.parametrize('record', [b'{"v":1,"uid":0', b'\xff\xfe', b'{"v":1,"uid":99999999999,"gid":0,"mode":493,"atime_ns":1,"mtime_ns":1,"xattrs":{}}',
	b'{"v":1,"uid":0,"gid":0,"mode":493,"atime_ns":1,"mtime_ns":99999999999999999999999999999,"xattrs":{}}', b'{"v":1,"uid":0,"gid":0,"mode":99999,"atime_ns":1,"mtime_ns":1,"xattrs":{}}'])
def test_a_record_that_cannot_be_decoded_warns_once_and_the_top_folder_gets_the_version_folders_own(job, tmp_path, capsys, record):
	seed_monitor(job, {'a': 'a'})
	os.chmod(job.monitor, 0o750)
	run_backup(job)
	write_rule(job)
	version = version_path(job, 0)
	os.setxattr(version, rv.ROOT_META_XATTR, record)
	out = destination(tmp_path)
	code, stdout, err = restore(tmp_path, capsys, job.monitor + '/', out, '--version', '0')
	top = os.path.join(out, os.path.basename(job.monitor))
	assert code == 0, err
	assert err.count("its version folder's record of the monitored root cannot be read") == 1 and "it gets the version folder's own" in err
	assert metadata(top) == metadata(version) and 'Traceback' not in err


@root_only
def test_a_record_that_cannot_be_read_warns(tmp_path, monkeypatch):
	source, dest = tmp_path / 'held', tmp_path / 'made'
	source.mkdir()
	dest.mkdir()
	os.setxattr(source, rv.ROOT_META_XATTR, rv.encode_root_meta(rv.RootMeta(1, 2, 0o700, 5, 6, {})))
	getxattr = os.getxattr
	def refusing(path, name, *args, **kwargs):
		if name == rv.ROOT_META_XATTR:
			raise OSError(errno.EIO, os.strerror(errno.EIO))
		return getxattr(path, name, *args, **kwargs)
	monkeypatch.setattr(os, 'getxattr', refusing)
	why = []
	assert rv.restore_folder_meta(str(source), str(dest), top=True, warn=why.append) is None
	assert len(why) == 1 and 'cannot be read' in why[0] and 'Input/output error' in why[0]
	assert os.lstat(dest).st_uid == os.lstat(source).st_uid


def record_reads(monkeypatch, listed=True):
	'''
	The paths os.getxattr is asked ROOT_META_XATTR of, in order, through a wrapper of the os.getxattr current at its setup; with listed False,
	os.listxattr (wrapped alike) leaves that name out, as ntfs-3g's listing leaves out the trusted.* names a read by name finds (round 0.56's
	VM run V-R2). Returns (the reads, the paths listed).
	'''
	reads, listings = [], []
	getxattr, listxattr = os.getxattr, os.listxattr
	def reading(path, name, *args, **kwargs):
		if name == rv.ROOT_META_XATTR:
			reads.append(path)
		return getxattr(path, name, *args, **kwargs)
	def listing(path, *args, **kwargs):
		listings.append(path)
		return [name for name in listxattr(path, *args, **kwargs) if name != rv.ROOT_META_XATTR]
	monkeypatch.setattr(os, 'getxattr', reading)
	if not listed:
		monkeypatch.setattr(os, 'listxattr', listing)
	return reads, listings


def given(path):
	'''What a restore gives a folder, its atime among it: mode bits, owner, group, atime, mtime.'''
	st = os.lstat(path)
	return stat.S_IMODE(st.st_mode), st.st_uid, st.st_gid, st.st_atime_ns, st.st_mtime_ns


@root_only
def test_a_record_the_listing_leaves_out_is_read_by_its_name(tmp_path, monkeypatch):
	# FAILS: 0.56 gives the folder its own mode and times (probed): it reads the record only where the version folder's listing names it, and
	# ntfs-3g's leaves trusted.* names out (round 0.56's VM run V-R2, on a pool and off one). The version folder (0755, root's, today's times)
	# holds a record of 65534:65534 0700 and times 5 and 6, which os.listxattr leaves out: the top folder gets the record's, with no warning, the
	# record read by its name from the version folder
	source, dest = tmp_path / 'held', tmp_path / 'made'
	source.mkdir()
	dest.mkdir()
	os.chmod(source, 0o755)
	os.setxattr(source, rv.ROOT_META_XATTR, rv.encode_root_meta(rv.RootMeta(OTHER, OTHER, 0o700, 5, 6, {})))
	reads, listings = record_reads(monkeypatch, listed=False)
	why = []
	assert rv.restore_folder_meta(str(source), str(dest), top=True, warn=why.append) is None
	assert given(dest) == (0o700, OTHER, OTHER, 5, 6) and why == []
	assert reads == [str(source)] and listings


@root_only
def test_on_a_pool_the_first_disk_whose_record_decodes_wins_with_no_warning(tmp_path, monkeypatch):
	# FAILS on 0.56: the top folder gets the version folder's own (0755, root's, today's times): 0.56 reads the record only where the pool's listing
	# names it, and the pool can show a part that holds none (an older version's ext4 part after the held-name way out, V-R2). A stand-in pool
	# (rv.pool_state) whose disks are plain folders, each holding V0's part: the first not mounted (no mount id), so a bare folder of the disk
	# above, holding a record of 0711 that must not count; the second an undecodable record; the third a record of 65534:65534 0700, times 5 and 6.
	# V0 as the pool shows it holds none, and the listing leaves the name out alike: the top folder gets the third's, with no warning, the
	# mounted disks read in the pool's order and the one not mounted not at all
	real = os.path.realpath(tmp_path)
	pool, disks = os.path.join(real, 'pool'), [os.path.join(real, f'disk{n}') for n in (1, 2, 3)]
	for folder in [pool] + disks:
		os.makedirs(os.path.join(folder, 'V0'), mode=0o755)
	os.setxattr(os.path.join(disks[0], 'V0'), rv.ROOT_META_XATTR, rv.encode_root_meta(rv.RootMeta(OTHER, OTHER, 0o711, 7, 8, {})))
	os.setxattr(os.path.join(disks[1], 'V0'), rv.ROOT_META_XATTR, b'{"v":1,"uid":0')
	os.setxattr(os.path.join(disks[2], 'V0'), rv.ROOT_META_XATTR, rv.encode_root_meta(rv.RootMeta(OTHER, OTHER, 0o700, 5, 6, {})))
	state = rv.PoolState(pool, ((disks[0], None), (disks[1], '7'), (disks[2], '8')), f'disk {disks[0]} of pool {pool} is not mounted', '9')
	looks = []
	monkeypatch.setattr(rv, 'pool_state', lambda path, *args, **kwargs: (looks.append(path), state)[1])
	reads, listings = record_reads(monkeypatch, listed=False)
	source, dest = os.path.join(pool, 'V0'), tmp_path / 'made'
	dest.mkdir()
	why = []
	assert rv.restore_folder_meta(source, str(dest), top=True, warn=why.append) is None
	assert given(dest) == (0o700, OTHER, OTHER, 5, 6) and why == []
	assert looks == [source] and reads == [os.path.join(disks[1], 'V0'), os.path.join(disks[2], 'V0')] and listings


@root_only
def test_no_record_gives_the_folders_own_with_no_warning(tmp_path):
	# pin: a version folder that holds no record (a version from before records, a filesystem without extended attributes) gives the top folder its
	# own mode, owner and times, with no warning, on 0.56 (which finds no record in the listing) as here (where the read by its name finds none)
	source, dest = tmp_path / 'held', tmp_path / 'made'
	source.mkdir()
	dest.mkdir()
	os.chown(source, OTHER, OTHER)
	os.chmod(source, 0o751)
	os.utime(source, ns=(5, 6))
	why = []
	assert rv.restore_folder_meta(str(source), str(dest), top=True, warn=why.append) is None
	assert given(dest) == (0o751, OTHER, OTHER, 5, 6) and why == []


@root_only
def test_an_undecodable_record_warns_once(tmp_path):
	# pin: a version folder whose record cannot be decoded, its listing left alone (root's names it): one warning, and the top folder gets the version
	# folder's own mode, owner and times, on 0.56 (which reads the record as listed) as here (which reads it by its name)
	source, dest = tmp_path / 'held', tmp_path / 'made'
	source.mkdir()
	dest.mkdir()
	os.setxattr(source, rv.ROOT_META_XATTR, b'{"v":1,"uid":0')
	os.chown(source, OTHER, OTHER)
	os.chmod(source, 0o751)
	os.utime(source, ns=(5, 6))
	why = []
	assert rv.restore_folder_meta(str(source), str(dest), top=True, warn=why.append) is None
	assert len(why) == 1 and why[0].startswith("its version folder's record of the monitored root cannot be read: ") and why[0].endswith("; it gets the version folder's own")
	assert given(dest) == (0o751, OTHER, OTHER, 5, 6)


def test_a_record_of_a_root_dated_before_1970_encodes_and_decodes(tmp_path):
	meta = rv.RootMeta(1, 2, 0o750, -315619200 * 10 ** 9, -315619200 * 10 ** 9 + 7, {'user.a': b'b'})
	assert rv.decode_root_meta(rv.encode_root_meta(meta)) == meta
	root, version = tmp_path / 'root', tmp_path / 'V0'
	root.mkdir()
	version.mkdir()
	os.utime(root, ns=(meta.atime_ns, meta.mtime_ns))
	if ROOT:
		assert rv.record_root_meta(str(root), str(version))
		got = rv.load_root_meta(str(version))
		assert got is not None and got.mtime_ns == meta.mtime_ns
		dest = tmp_path / 'made'
		dest.mkdir()
		assert rv.restore_folder_meta(str(version), str(dest), top=True) is None
		assert os.lstat(dest).st_mtime_ns == meta.mtime_ns


@pytest.mark.parametrize('field,value', [('uid', 2 ** 32), ('gid', -1), ('mode', 0o10000), ('atime_ns', 2 ** 63 * 10 ** 9), ('mtime_ns', -2 ** 63 * 10 ** 9 - 1), ('uid', True), ('mtime_ns', 1.5)])
def test_a_record_with_a_number_out_of_range_is_not_one(field, value):
	record = {'v': 1, 'uid': 0, 'gid': 0, 'mode': 0o755, 'atime_ns': 1, 'mtime_ns': 1, 'xattrs': {}}
	record[field] = value
	with pytest.raises(ValueError):
		rv.decode_root_meta(json.dumps(record).encode())


@pytest.mark.parametrize('value', [None, 'yes', 1, 0, [], 'true'], ids=['null', 'yes', 'the number 1', 'the number 0', 'a list', 'the string true'])
def test_a_record_whose_xattrs_left_out_is_not_true_or_false_is_not_one(value):
	# fails on 1fdbdd6 for null only, which it read as the field's absence (a 0.55.6 record, with no "xattrs_left_out"): a damaged 0.55.7
	# record would then read as an older one, whose set lives in its own field, and a lost vault database and file go on from it. A record
	# that has the field says true or false (spec section 4.1); one without it is an older record's, and reads as such
	record = {'v': 1, 'uid': 0, 'gid': 0, 'mode': 0o755, 'atime_ns': 1, 'mtime_ns': 1, 'xattrs': {}}
	for left_out in (True, False):
		assert rv.decode_root_meta(json.dumps(dict(record, xattrs_left_out=left_out)).encode()).xattrs_left_out is left_out
	assert rv.decode_root_meta(json.dumps(record).encode()).xattrs_left_out is None
	with pytest.raises(ValueError):
		rv.decode_root_meta(json.dumps(dict(record, xattrs_left_out=value)).encode())


def logged(monkeypatch):
	lines = []
	logger = rv.backuperTeeLogToTl
	monkeypatch.setattr(rv, 'backuperTeeLogToTl', lambda *args, **kwargs: (lines.append((args, kwargs)), logger(*args, **kwargs))[1])
	return lines


@root_only
def test_a_record_that_cannot_be_written_logs_once_per_job_and_says_when_it_works_again(job, monkeypatch):
	seed_monitor(job, {'a.txt': 'a'})
	real = os.setxattr
	failing = [True]
	def no_room(path, name, *args, **kwargs):
		if name == rv.ROOT_META_XATTR and failing[0]:
			raise OSError(errno.ENOSPC, os.strerror(errno.ENOSPC))
		return real(path, name, *args, **kwargs)
	monkeypatch.setattr(os, 'setxattr', no_room)
	lines = logged(monkeypatch)
	text = lambda: [kwargs['message'] for args, kwargs in lines if 'metadata of' in kwargs.get('message', '')]
	version = os.path.join(job.root, 'V')
	os.mkdir(version)
	for _ in range(3):
		assert not rv.record_root_meta(job.monitor, version)
	assert len(text()) == 1 and 'Cannot keep the metadata' in text()[0]
	assert [kwargs.get('error') for args, kwargs in lines][-1] is True
	failing[0] = False
	assert rv.record_root_meta(job.monitor, version) and rv.record_root_meta(job.monitor, version)
	assert len(text()) == 2 and 'again' in text()[1] and not lines[-1][1].get('error')
	# failing again is news again; the root changes first, as an equal record is not written again
	os.chmod(job.monitor, 0o750)
	failing[0] = True
	assert not rv.record_root_meta(job.monitor, version)
	assert len(text()) == 3 and 'Cannot keep the metadata' in text()[2]
	rv.ROOT_META_TROUBLE.clear()


@root_only
def test_a_root_whose_attributes_do_not_fit_gets_a_record_without_them_and_one_line(job, monkeypatch):
	seed_monitor(job, {'a.txt': 'a'})
	os.chmod(job.monitor, 0o750)
	os.setxattr(job.monitor, 'user.big', b'x' * 3000)
	real = os.setxattr
	def small(path, name, value, *args, **kwargs):
		if name == rv.ROOT_META_XATTR and len(value) > 3500:
			raise OSError(errno.ENOSPC, os.strerror(errno.ENOSPC))
		return real(path, name, value, *args, **kwargs)
	monkeypatch.setattr(os, 'setxattr', small)
	lines = logged(monkeypatch)
	version = os.path.join(job.root, 'V')
	os.mkdir(version)
	assert len(rv.encode_root_meta(rv.RootMeta(0, 0, 0, 0, 0, {'user.big': b'x' * 3000}))) > 3500
	for _ in range(3):
		assert rv.record_root_meta(job.monitor, version)
	got = rv.load_root_meta(version)
	assert got.xattrs == {} and got.mode == 0o750
	said = [kwargs for args, kwargs in lines if 'do not fit' in kwargs.get('message', '')]
	assert len(said) == 1 and not said[0].get('error') and 'without them' in said[0]['message']
	rv.ROOT_META_TROUBLE.clear()


@root_only
def test_a_trimmed_record_that_cannot_be_written_either_logs_one_error_and_no_false_line(job, monkeypatch):
	seed_monitor(job, {'a.txt': 'a'})
	os.setxattr(job.monitor, 'user.small', b'1')
	real = os.setxattr
	def full(path, name, *args, **kwargs):
		if name == rv.ROOT_META_XATTR:
			raise OSError(errno.ENOSPC, os.strerror(errno.ENOSPC))
		return real(path, name, *args, **kwargs)
	monkeypatch.setattr(os, 'setxattr', full)
	lines = logged(monkeypatch)
	for i in range(3):
		version = os.path.join(job.root, f'V{i}')
		os.mkdir(version)
		assert not rv.record_root_meta(job.monitor, version)
	messages = [kwargs for args, kwargs in lines]
	assert len(messages) == 1 and messages[0].get('error') and 'Cannot keep the metadata' in messages[0]['message']
	assert not [m for m in messages if 'do not fit' in m['message']]
	rv.ROOT_META_TROUBLE.clear()


@root_only
def test_two_vaults_backing_up_one_root_are_told_apart_when_one_cannot_keep_the_record(job, monkeypatch):
	seed_monitor(job, {'a.txt': 'a'})
	real = os.setxattr
	bad = os.path.join(job.root, 'vault_bad')
	good = os.path.join(job.root, 'vault_good')
	os.mkdir(bad); os.mkdir(good)
	def bad_fails(path, name, *args, **kwargs):
		if name == rv.ROOT_META_XATTR and str(path).startswith(bad):
			raise OSError(errno.ENOTSUP, os.strerror(errno.ENOTSUP))
		return real(path, name, *args, **kwargs)
	monkeypatch.setattr(os, 'setxattr', bad_fails)
	lines = logged(monkeypatch)
	for i in range(3):
		for vault, ok in ((bad, False), (good, True)):
			version = os.path.join(vault, f'V{i}')
			os.mkdir(version)
			assert rv.record_root_meta(job.monitor, version) is ok
	messages = [kwargs for args, kwargs in lines]
	assert len(messages) == 1 and messages[0].get('error') and 'Cannot keep the metadata' in messages[0]['message']
	assert not [m for m in messages if 'again' in m['message']]
	rv.ROOT_META_TROUBLE.clear()


def root_meta_store(monkeypatch, limit=None):
	'''
	ROOT_META_XATTR kept in a dict by real path, so these tests run without root (trusted.* needs it): os.getxattr and
	os.setxattr of that one name go to the dict, every other name to the filesystem. A value longer than limit raises ENOSPC.
	Returns the dict and the writes of that name in order, (real path, the name of the function that called setxattr).
	'''
	store, writes = {}, []
	real_get, real_set = os.getxattr, os.setxattr
	def getxattr(path, name, *args, **kwargs):
		if name != rv.ROOT_META_XATTR:
			return real_get(path, name, *args, **kwargs)
		try:
			return store[os.path.realpath(path)]
		except KeyError:
			raise OSError(errno.ENODATA, os.strerror(errno.ENODATA), path) from None
	def setxattr(path, name, value, *args, **kwargs):
		if name != rv.ROOT_META_XATTR:
			return real_set(path, name, value, *args, **kwargs)
		writes.append((os.path.realpath(path), sys._getframe(1).f_code.co_name))
		if limit is not None and len(value) > limit:
			raise OSError(errno.ENOSPC, os.strerror(errno.ENOSPC), path)
		store[os.path.realpath(path)] = bytes(value)
	monkeypatch.setattr(os, 'getxattr', getxattr)
	monkeypatch.setattr(os, 'setxattr', setxattr)
	monkeypatch.setattr(rv, 'ROOT_META_TROUBLE', {})
	return store, writes


def still_root(root):
	'''Sets root's atime 10 s past its mtime and ctime, so relatime moves it in no walk of the next day (no trace of the test's own reads).'''
	st = os.lstat(root)
	os.utime(root, ns=(max(st.st_mtime_ns, time.time_ns()) + 10 ** 10, st.st_mtime_ns))


def root_now(root):
	'''
	The RootMeta of root's own owner, mode, times and extended attributes now, all kept, as a commit's record_root_meta() writes them:
	a record holds no set (None), and 0.55.7's says whether it left the attributes out, which is for a test to assert: compare with
	the first six fields ([:6]) where the test holds on the base, or _replace the last two.
	'''
	st = os.lstat(root)
	xattrs = {name: os.getxattr(root, name, follow_symlinks=False) for name in rv.xattr_names(root)}
	return rv.RootMeta(st.st_uid, st.st_gid, stat.S_IMODE(st.st_mode), st.st_atime_ns, st.st_mtime_ns, xattrs)


def one_file_batch(job, i):
	'''A batch of one file in a subfolder, sub/f.txt written anew: the root's own times stay. The newest version's folder.'''
	with open(os.path.join(job.monitor, 'sub', 'f.txt'), 'w') as f:
		f.write('x' * (i + 2))
	return run_backup(job, OrderedDict([event_entry(job, 'sub/f.txt', 'modify')]))[-1]


def a_root_with_v0(job, **xattrs):
	seed_monitor(job, {'sub/f.txt': 'a'})
	for name, value in xattrs.items():
		os.setxattr(job.monitor, name, value)
	still_root(job.monitor)
	return run_backup(job)[-1]


def root_meta_writes(writes, since=0):
	return [w for w in writes[since:] if w[1] == 'record_root_meta']


def test_an_unchanged_root_record_is_not_written_again(job, monkeypatch):
	# pin: a root that did not change writes no record at a commit: the hand-over copies the version before's record onto the new version, and a
	# record equal byte for byte is not written again. On main (b565fd2) the same call came at the end of the replay and found it equal too
	store, writes = root_meta_store(monkeypatch)
	a_root_with_v0(job)
	after_v0 = len(writes)
	assert root_meta_writes(writes) and after_v0
	for i in range(3):
		newest = one_file_batch(job, i)
	assert root_meta_writes(writes, after_v0) == []
	assert rv.load_root_meta(newest)[:6] == root_now(job.monitor)[:6]


def test_a_chmod_of_the_root_writes_its_record(job, monkeypatch):
	# pin: a chmod of the root, then one batch: one write from record_root_meta, the newest version's record has the new mode
	store, writes = root_meta_store(monkeypatch)
	a_root_with_v0(job)
	os.chmod(job.monitor, 0o750)
	still_root(job.monitor)
	after = len(writes)
	newest = one_file_batch(job, 0)
	assert len(root_meta_writes(writes, after)) == 1
	assert rv.load_root_meta(newest).mode == 0o750 and rv.load_root_meta(newest)[:6] == root_now(job.monitor)[:6]


def trimmed_lines(lines):
	return [kwargs for args, kwargs in lines if 'do not fit' in kwargs.get('message', '')]


def test_a_trimmed_record_is_written_every_batch_and_said_once(job, monkeypatch):
	# fails on eaae488 (no xattrs_left_out): a root whose user.big of 3000 bytes does not fit (a limit of 3,500 bytes): each batch writes
	# the trimmed record, which says it left the attributes out
	store, writes = root_meta_store(monkeypatch, limit=3500)
	lines = logged(monkeypatch)
	a_root_with_v0(job, **{'user.big': b'x' * 3000})
	for i in range(3):
		after = len(writes)
		newest = one_file_batch(job, i)
		assert root_meta_writes(writes, after)
		assert rv.load_root_meta(newest) == root_now(job.monitor)._replace(xattrs={}, xattrs_left_out=True)
	assert len(trimmed_lines(lines)) == 1


def test_a_trimmed_record_after_a_restart_is_said_once_more(job, monkeypatch):
	# pin: as above, then a restart (ROOT_META_TROUBLE emptied) with the trimmed record on the tree: the next batch says it once
	store, writes = root_meta_store(monkeypatch, limit=3500)
	lines = logged(monkeypatch)
	a_root_with_v0(job, **{'user.big': b'x' * 3000})
	one_file_batch(job, 0)
	assert len(trimmed_lines(lines)) == 1
	rv.ROOT_META_TROUBLE.clear()
	one_file_batch(job, 1)
	one_file_batch(job, 2)
	assert len(trimmed_lines(lines)) == 2


def a_version_folder(job, name='V'):
	version = os.path.join(job.root, name)
	os.mkdir(version)
	return version


def test_a_root_whose_attributes_do_not_fit_gets_a_record_that_says_it_left_them_out(job, monkeypatch):
	# fails on eaae488 (no xattrs_left_out): a root whose user.big of 3000 bytes does not fit (a limit of 3,500 bytes) gets the record
	# without its attributes, "xattrs_left_out": true, and no set, saying so once; one that fits says false (spec section 4.1, Q20)
	store, writes = root_meta_store(monkeypatch, limit=3500)
	lines = logged(monkeypatch)
	seed_monitor(job, {'a.txt': 'a'})
	os.setxattr(job.monitor, 'user.big', b'x' * 3000)
	for i in range(2):
		version = a_version_folder(job, f'V{i}')
		assert rv.record_root_meta(job.monitor, version)
		got = rv.load_root_meta(version)
		assert got.xattrs == {} and got.xattrs_left_out is True and got.inner_mounts is None
		assert 'inner_mounts' not in json.loads(store[os.path.realpath(version)])
	assert len(trimmed_lines(lines)) == 1 and 'without them' in trimmed_lines(lines)[0]['message']
	os.removexattr(job.monitor, 'user.big')
	version = a_version_folder(job, 'V2')
	assert rv.record_root_meta(job.monitor, version)
	assert rv.load_root_meta(version).xattrs_left_out is False


def test_a_record_holds_no_set_and_no_marker_and_keeps_the_roots_attributes(job, monkeypatch):
	# fails on eaae488 (no xattrs_left_out): the record trades no room with the set any more, and 0.55.7's holds none of it, not even a
	# marker of an empty one (the 500-mount test below runs a commit with a set): it keeps the root's user.small, its mode, says it left
	# nothing out, and holds no "inner_mounts"; nothing is said
	store, writes = root_meta_store(monkeypatch, limit=3500)
	lines = logged(monkeypatch)
	seed_monitor(job, {'a.txt': 'a'})
	os.chmod(job.monitor, 0o750)
	os.setxattr(job.monitor, 'user.small', b'1')
	version = a_version_folder(job)
	for _ in range(3):
		assert rv.record_root_meta(job.monitor, version)
	got = rv.load_root_meta(version)
	assert got.xattrs == {'user.small': b'1'} and got.inner_mounts is None and got.xattrs_left_out is False and got.mode == 0o750
	assert 'inner_mounts' not in json.loads(store[os.path.realpath(version)])
	assert len(store[os.path.realpath(version)]) < 300
	assert lines == []


def test_a_record_that_does_not_fit_with_nothing_left_out_is_an_error(job, monkeypatch):
	# nothing to leave out (no attributes, no set) and the owner, mode and times alone do not fit (a limit of 10 bytes): the 'failed' error
	store, writes = root_meta_store(monkeypatch, limit=10)
	lines = logged(monkeypatch)
	seed_monitor(job, {'a.txt': 'a'})
	assert not rv.record_root_meta(job.monitor, a_version_folder(job))
	messages = [kwargs for args, kwargs in lines]
	assert len(messages) == 1 and messages[0].get('error') and 'Cannot keep the metadata' in messages[0]['message']


def test_a_skip_ends_a_failed_state_with_its_line(job, monkeypatch):
	# pin: a 'failed' state with an equal record on the tree (the hand-over's copy of the version before's): the next batch writes nothing, says
	# "is kept on ... again" once, and the state is gone. The same on main (b565fd2)
	store, writes = root_meta_store(monkeypatch)
	a_root_with_v0(job)
	rv.ROOT_META_TROUBLE[(job.monitor, job.job_vault)] = 'failed'
	lines = logged(monkeypatch)
	after = len(writes)
	one_file_batch(job, 0)
	assert root_meta_writes(writes, after) == []
	again = [kwargs for args, kwargs in lines if 'is kept on' in kwargs.get('message', '') and 'again' in kwargs['message']]
	assert len(again) == 1 and not again[0].get('error')
	assert rv.ROOT_META_TROUBLE == {}


# ---- D3, item 1: a 0.55.6 root-meta record's inner mounts read back; from 0.55.7 on a record holds none ---------------------

def test_a_0556_record_reads_its_inner_mounts_back_and_none_is_written_from_0557_on():
	# fails on 8746d84 at its last line (encode_root_meta() still wrote the field when given a set, which no caller gives since Task 12; the
	# final fix wave's FW9 took that branch out): a record 0.55.6 wrote, by hand, holds the set its commit remembered, each name as the
	# manifest stores it (storable_name()), so a name that is not UTF-8 reads back as it was, and an empty set reads back empty, not as never
	# recorded. A record encoded from 0.55.7 on holds no set, whatever the meta given says
	mounts = ['disk/', 'a b/', 'bad\udcff/']
	record = {'v': 1, 'uid': 1, 'gid': 2, 'mode': 0o750, 'atime_ns': 3, 'mtime_ns': 4, 'xattrs': {'user.a': 'Yg=='},
		'inner_mounts': [rv.storable_name(rel) for rel in mounts]}
	meta = rv.decode_root_meta(json.dumps(record).encode('ascii'))
	assert meta == rv.RootMeta(1, 2, 0o750, 3, 4, {'user.a': b'b'}, mounts)
	record['inner_mounts'] = []
	assert rv.decode_root_meta(json.dumps(record).encode('ascii')).inner_mounts == []
	assert 'inner_mounts' not in json.loads(rv.encode_root_meta(meta))


@pytest.mark.parametrize('field', ['absent', 5, ['disk/', 5], 'disk/', None], ids=['absent', 'a number', 'a list holding a number', 'a string', 'null'])
def test_a_record_without_the_field_or_with_a_damaged_one_reads_none(field):
	# fails on main (no field): a record 0.55.5 wrote has none, and a damaged field costs a whole-job restore nothing of the root's
	# metadata
	record = {'v': 1, 'uid': 1, 'gid': 2, 'mode': 0o750, 'atime_ns': 3, 'mtime_ns': 4, 'xattrs': {'user.a': 'Yg=='}}
	if field != 'absent':
		record['inner_mounts'] = field
	meta = rv.decode_root_meta(json.dumps(record).encode())
	assert meta.inner_mounts is None
	assert meta[:6] == (1, 2, 0o750, 3, 4, {'user.a': b'b'})


PAUSED_LINE = 'Inner mounts not mounted, keeping their last backed-up contents: disk/'


def remove_the_manifest(job):
	'''The job's vault database gone, as when it is lost or removed from outside.'''
	for suffix in ('', '-journal'):
		try:
			os.remove(os.path.join(job.job_vault, rv.MANIFEST_FILE_NAME + suffix))
		except FileNotFoundError:
			pass


def a_vault_whose_manifest_is_lost_with_its_inner_disk_unmounted(job, monkeypatch):
	'''
	V0 of a.txt and disk/, an inner disk (the mount table stood in for) holding f.txt and sub/g.txt; then the vault database
	removed, the disk unmounted (out of the table, its folder the empty mount point, what it held moved aside) and a.txt
	changed. Returns a function that mounts it again, with what it held.
	'''
	from tests.test_inner_mounts import _fake_mounts
	seed_monitor(job, {'a.txt': 'a', 'disk/f.txt': 'f', 'disk/sub/g.txt': 'g'})
	_fake_mounts(monkeypatch, job, ['disk/'])
	run_backup(job)
	remove_the_manifest(job)
	disk, aside = os.path.join(job.monitor, 'disk'), os.path.join(job.root, 'aside')
	os.rename(disk, aside)
	os.mkdir(disk)
	_fake_mounts(monkeypatch, job, [])
	write(job, 'a.txt', 'changed')
	def mount():
		os.rmdir(disk)
		os.rename(aside, disk)
		_fake_mounts(monkeypatch, job, ['disk/'])
	return mount


def disk_inodes(version):
	'''The inodes of disk/'s files in version: a copy made anew is another inode.'''
	return {rel: os.lstat(os.path.join(version, 'disk', rel)).st_ino for rel in ('f.txt', 'sub/g.txt')}


def holds_the_disk(version):
	return tree(os.path.join(version, 'disk')) == {'f.txt': 'f', 'sub/': None, 'sub/g.txt': 'g'}


def test_a_lost_manifest_still_pauses_an_inner_disk_unmounted_at_that_moment(job, monkeypatch, poll_fast):
	# fails on main (commits the folder empty): the job vault's file names disk/ (V0's record, a 0.55.7 one, holds no set), so the start's
	# comparison over a rebuilt manifest pauses it, the new version keeps its files, and once it is mounted again nothing is copied
	from tests.test_inner_mounts import _lines
	root_meta_store(monkeypatch)
	mount = a_vault_whose_manifest_is_lost_with_its_inner_disk_unmounted(job, monkeypatch)
	lines = _lines(monkeypatch)
	versions = run_backup(job)
	assert len(versions) == 2 and open(os.path.join(versions[1], 'a.txt')).read() == 'changed'
	assert holds_the_disk(versions[1])
	assert PAUSED_LINE in lines
	inodes = disk_inodes(versions[1])
	mount()
	del lines[:]
	newest = run_backup(job)[-1]
	assert PAUSED_LINE not in lines
	assert holds_the_disk(newest) and disk_inodes(newest) == inodes


def test_a_rebuild_committed_by_a_comparison_leaves_the_key_absent(job, monkeypatch, poll_fast):
	# fails on main (commits the folder empty): as above, with the first attempt failing after its comparison committed the
	# rebuilt manifest (a stand-in raising JobFailure at the estimate). The key stays absent, so the next attempt still reads
	# the job vault's file and pauses disk/
	from tests.test_inner_mounts import _lines
	root_meta_store(monkeypatch)
	a_vault_whose_manifest_is_lost_with_its_inner_disk_unmounted(job, monkeypatch)
	def failing(*args, **kwargs):
		raise rv.JobFailure('the estimate stood in for fails')
	with monkeypatch.context() as estimating:
		estimating.setattr(rv, 'get_backup_size_inode', failing)
		with pytest.raises(rv.JobFailure, match='stood in for'):
			run_backup(job)
	v0 = versions(job)[0].path
	manifest = rv.VaultManifest(job.job_vault)
	try:
		assert manifest.describes(v0)
		assert manifest.conn.execute("SELECT value FROM meta WHERE key = 'inner_mounts'").fetchone() is None
	finally:
		manifest.close()
	lines = _lines(monkeypatch)
	committed = run_backup(job)
	assert len(committed) == 2 and holds_the_disk(committed[1])
	assert PAUSED_LINE in lines


def test_a_failed_record_write_leaves_the_record_the_version_had(job, monkeypatch, poll_fast):
	# the write at a commit fails (EIO) for a root whose mode changed: the version keeps the record the batch before wrote (the hand-over
	# copied it), the first batch's, with its mode and set (a pin), so a whole-job restore gives the top folder that, and the line says so
	# (fails on 13e92a0: it said the restore gives the version folder's own)
	from tests.test_inner_mounts import _lines
	store, writes = root_meta_store(monkeypatch)
	seed_monitor(job, {'sub/f.txt': 'a'})
	still_root(job.monitor)
	v0 = run_backup(job)[-1]
	first = rv.load_root_meta(v0)
	stored = os.setxattr
	def failing(path, name, *args, **kwargs):
		# the commit's write only: the hand-over's copy of the record onto the new version works
		if name == rv.ROOT_META_XATTR and sys._getframe(1).f_code.co_name == 'record_root_meta':
			raise OSError(errno.EIO, os.strerror(errno.EIO), path)
		return stored(path, name, *args, **kwargs)
	monkeypatch.setattr(os, 'setxattr', failing)
	lines = _lines(monkeypatch)
	os.chmod(job.monitor, 0o750)
	newest = one_file_batch(job, 0)
	assert rv.load_root_meta(newest) == first and first.mode != 0o750
	failed = [line for line in lines if 'Cannot keep the metadata' in line]
	assert len(failed) == 1 and 'the version keeps the record its folder holds' in failed[0]


@pytest.mark.parametrize('failure', ['EIO', 'a record that is no JSON', 'a record that is not ASCII', 'a record of another version'])
def test_a_record_that_is_there_and_cannot_be_read_stops_the_backup_over_a_lost_manifest(job, monkeypatch, poll_fast, failure):
	# R24: the vault database lost and the newest version's record unreadable (EIO) or undecodable: no answer for the inner mounts, as an empty one
	# would commit an unmounted inner disk's folder empty. The attempt fails (JobFailure) naming the version folder and the error, and
	# commits nothing; with the attribute removed (none there) it goes on. Fails on 102cf04: the record is taken for none, and a version commits.
	# From 0.55.7 the job vault's file is read first, so it is lost too (spec section 4.1)
	store, writes = root_meta_store(monkeypatch)
	a_vault_whose_manifest_is_lost_with_its_inner_disk_unmounted(job, monkeypatch)
	lose_the_file(job)
	v0 = versions(job)[0].path
	real_get = os.getxattr
	if failure == 'EIO':
		def getxattr(path, name, *args, **kwargs):
			if name == rv.ROOT_META_XATTR and os.path.realpath(path) == os.path.realpath(v0):
				raise OSError(errno.EIO, os.strerror(errno.EIO), path)
			return real_get(path, name, *args, **kwargs)
		monkeypatch.setattr(os, 'getxattr', getxattr)
	else:
		store[os.path.realpath(v0)] = {'a record that is no JSON': b'{"v": 1,', 'a record that is not ASCII': b'{"v": 1, "uid": "\xff"}', 'a record of another version': b'{"v": 2}'}[failure]
	with pytest.raises(rv.JobFailure) as stopped:
		run_backup(job)
	assert v0 in stopped.value.reason and rv.ROOT_META_XATTR in stopped.value.reason and 'setfattr -x' in stopped.value.reason
	assert len(versions(job)) == 1
	if failure == 'EIO':
		monkeypatch.setattr(os, 'getxattr', real_get)
		# read again, the record (0.55.7's) holds no set: it lived in the file, which is lost too
		with pytest.raises(rv.JobFailure) as stopped:
			run_backup(job)
		assert stopped.value.reason == lost_set_text(job) and len(versions(job)) == 1
	# the way out the line names: the attribute removed, none there, and the backup goes on without the set
	del store[os.path.realpath(v0)]
	assert len(run_backup(job)) == 2


@pytest.mark.parametrize('answer', [errno.ENODATA, errno.ENOTSUP], ids=['ENODATA', 'ENOTSUP'])
def test_no_record_and_no_room_for_one_are_nothing_remembered(job, monkeypatch, answer):
	# pin: no attribute (ENODATA) and a filesystem with none (ENOTSUP) are the record's own "none": no mounts, no failure. A record with no
	# field (0.55.5's) reads none too, and the manifest's own key is never overridden by the record
	os.makedirs(job.job_vault, exist_ok=True)
	manifest = rv.VaultManifest(job.job_vault)
	try:
		def refuses(version_path):
			raise OSError(answer, os.strerror(answer), version_path)
		monkeypatch.setattr(rv, 'load_root_meta', refuses)
		assert rv.remembered_inner_mounts(manifest, '/v/V0--x') == []
		monkeypatch.setattr(rv, 'load_root_meta', lambda version_path: rv.RootMeta(1, 2, 0o750, 3, 4, {}))
		assert rv.remembered_inner_mounts(manifest, '/v/V0--x') == []
		monkeypatch.setattr(rv, 'load_root_meta', lambda version_path: pytest.fail('the record is read with the manifest holding the set'))
		manifest.begin()
		manifest.set_inner_mounts(['disk/'])
		manifest.commit()
		assert rv.remembered_inner_mounts(manifest, '/v/V0--x') == ['disk/']
	finally:
		manifest.close()


def test_a_record_whose_write_fails_logs_once_and_the_backup_commits(job, monkeypatch, poll_fast):
	# pin: the record's write failing at setxattr (EIO) over two batches: one "Cannot keep the metadata" line, and both commit
	from tests.test_inner_mounts import _lines
	root_meta_store(monkeypatch)
	stored = os.setxattr
	def failing(path, name, *args, **kwargs):
		if name == rv.ROOT_META_XATTR:
			raise OSError(errno.EIO, os.strerror(errno.EIO), path)
		return stored(path, name, *args, **kwargs)
	monkeypatch.setattr(os, 'setxattr', failing)
	lines = _lines(monkeypatch)
	seed_monitor(job, {'sub/f.txt': 'a'})
	assert len(run_backup(job)) == 1
	one_file_batch(job, 0)
	assert len(versions(job)) == 2
	assert sum('Cannot keep the metadata' in line for line in lines) == 1


# ---- round 0.55.7, spec 4.1: the inner mount set out of the record, in the manifest and the job vault's file -------------------

# the file's name and what it holds for an empty set: the form an operator writes by hand, which FAILED's line names
INNER_MOUNTS = '.reverberator_inner_mounts'
EMPTY_SET = b'{"v": 1, "inner_mounts": []}\n'


def inner_mounts_file(job):
	return os.path.join(job.job_vault, INNER_MOUNTS)


def file_bytes(job):
	with open(inner_mounts_file(job), 'rb') as f:
		return f.read()


def by_hand(job, text):
	with open(inner_mounts_file(job), 'w', encoding='utf-8') as f:
		f.write(text)


def lose_the_file(job):
	'''The job vault's file of inner mount points gone, as with the vault database, or as a vault 0.55.6 committed last has none.'''
	if os.path.lexists(inner_mounts_file(job)):
		os.remove(inner_mounts_file(job))


def lost_set_text(job):
	'''The JobFailure any 0.55.7 record gives over a lost manifest and file (it holds no set): the spec's text, naming the file.'''
	return (f'{inner_mounts_file(job)} is not there and the vault database lost the inner mount points it held: which inner disks are unmounted '
		'cannot be told; mount the job\'s inner disks, then write {"v": 1, "inner_mounts": []} into it to go on')


def test_the_inner_mounts_file_is_written_and_read_back(tmp_path):
	# fails on eaae488 (no such file, nor its functions): one line of JSON, {"v": 1, "inner_mounts": [...]}, ASCII, each rel as storable_name()
	# writes it, so a name that is not UTF-8 and one holding the escape read back as they were; none there is None; what an operator writes by
	# hand reads as written; nothing else is left in the job vault
	job_vault = str(tmp_path)
	assert rv.INNER_MOUNTS_FILE_NAME == INNER_MOUNTS
	assert rv.read_inner_mounts_file(job_vault) is None
	rels = ['a b/', 'bad\udcff/', 'café/', 'disk/', rv.NAME_ESCAPE + 'x/sub/']
	rv.keep_inner_mounts_file(job_vault, rels)
	data = (tmp_path / INNER_MOUNTS).read_bytes()
	assert data == (json.dumps({'v': 1, 'inner_mounts': [rv.storable_name(rel) for rel in rels]}) + '\n').encode('ascii')
	assert data.isascii() and data.count(b'\n') == 1
	assert rv.read_inner_mounts_file(job_vault) == rels
	assert os.listdir(job_vault) == [INNER_MOUNTS]
	(tmp_path / INNER_MOUNTS).write_text('{"v": 1, "inner_mounts": []}')
	assert rv.read_inner_mounts_file(job_vault) == []
	(tmp_path / INNER_MOUNTS).write_text('{"inner_mounts": ["d/"], "v": 1, "later": 5}')
	assert rv.read_inner_mounts_file(job_vault) == ['d/']


@pytest.mark.parametrize('data', [b'{"v": 1,', b'{"v": 2, "inner_mounts": []}', b'{"v": 1}', b'{"v": 1, "inner_mounts": "disk/"}',
	b'{"v": 1, "inner_mounts": ["disk/", 5]}', b'[]', b'', b'\xff'],
	ids=['no JSON', 'another version', 'no set', 'a string', 'a list holding a number', 'no object', 'empty', 'not UTF-8'])
def test_an_inner_mounts_file_of_another_shape_is_no_answer(tmp_path, data):
	# fails on eaae488 (no such function): ValueError, and a folder in its place an OSError, which the read order turns into FAILED
	(tmp_path / INNER_MOUNTS).write_bytes(data)
	with pytest.raises(ValueError):
		rv.read_inner_mounts_file(str(tmp_path))
	(tmp_path / INNER_MOUNTS).unlink()
	(tmp_path / INNER_MOUNTS).mkdir()
	with pytest.raises(OSError):
		rv.read_inner_mounts_file(str(tmp_path))


def test_a_set_of_500_inner_mounts_is_kept_in_the_file_and_the_record_keeps_the_roots_attributes(job, monkeypatch, poll_fast):
	# fails on eaae488, whose record held the set: with a limit of 3,500 bytes (about a folder's room for attributes on ext4 or f2fs) the
	# record of 500 inner mounts left out the root's user.small and the set. Now the file holds the 500 and the record keeps the root's
	# attributes, says it left none out, and holds no set (the VM gate: 2 KiB of attributes, 200 real mounts)
	from tests.test_inner_mounts import _fake_mounts
	store, writes = root_meta_store(monkeypatch, limit=3500)
	mounts = [f'mount{i:03}/' for i in range(500)]
	seed_monitor(job, {'a.txt': 'a'})
	for rel in mounts:
		os.mkdir(os.path.join(job.monitor, rel))
	os.setxattr(job.monitor, 'user.small', b'1')
	_fake_mounts(monkeypatch, job, mounts)
	v0 = run_backup(job)[-1]
	got = rv.load_root_meta(v0)
	assert got.xattrs == {'user.small': b'1'}
	assert got.inner_mounts is None and got.xattrs_left_out is False and len(store[os.path.realpath(v0)]) < 300
	assert json.loads(file_bytes(job)) == {'v': 1, 'inner_mounts': mounts}
	assert rv.read_inner_mounts_file(job.job_vault) == mounts


def test_a_file_that_cannot_be_written_fails_the_attempt_and_the_next_commits(job, monkeypatch, poll_fast):
	# fails on eaae488 (no file, so nothing fails): the set changes (disk/ mounted) and a folder stands at the place of the attempt's temp
	# (its random part made fixed for that one attempt): the attempt fails with JobFailure naming the file and the error, commits nothing
	# and leaves the file as it was; the next attempt, whose temp is another, commits and writes the file. The folder is no temp of ours
	from tests.test_inner_mounts import _fake_mounts
	root_meta_store(monkeypatch)
	seed_monitor(job, {'a.txt': 'a', 'disk/f.txt': 'f'})
	run_backup(job)
	before = file_bytes(job)
	_fake_mounts(monkeypatch, job, ['disk/'])
	write(job, 'a.txt', 'changed')
	temp = inner_mounts_file(job) + '.tmp-' + bytes(8).hex()
	os.mkdir(temp)
	real = os.urandom
	with monkeypatch.context() as fixed:
		fixed.setattr(rv.os, 'urandom', lambda n: bytes(n) if sys._getframe(1).f_code.co_name == 'keep_inner_mounts_file' else real(n))
		with pytest.raises(rv.JobFailure) as failed:
			run_backup(job)
	assert inner_mounts_file(job) in failed.value.reason and 'File exists' in failed.value.reason
	assert len(versions(job)) == 1 and file_bytes(job) == before == EMPTY_SET
	committed = run_backup(job)
	assert len(committed) == 2 and open(os.path.join(committed[1], 'a.txt')).read() == 'changed'
	assert json.loads(file_bytes(job))['inner_mounts'] == ['disk/']
	assert os.path.isdir(temp) and sorted(name for name in os.listdir(job.job_vault) if name.startswith(INNER_MOUNTS)) == [INNER_MOUNTS, os.path.basename(temp)]


def test_a_vaults_first_commit_writes_the_file_with_an_empty_set_and_a_record_without_one(job, monkeypatch, poll_fast):
	# fails on eaae488 (no file): V0 of a job with no inner mount writes {"v": 1, "inner_mounts": []}, and its record holds no
	# "inner_mounts", not even a marker of the empty set, and "xattrs_left_out": false
	store, writes = root_meta_store(monkeypatch)
	seed_monitor(job, {'a.txt': 'a'})
	v0 = run_backup(job)[-1]
	assert file_bytes(job) == EMPTY_SET
	record = json.loads(store[os.path.realpath(v0)])
	assert 'inner_mounts' not in record and record['xattrs_left_out'] is False


def watch_the_file_writes(monkeypatch):
	'''
	What keep_inner_mounts_file() does, in order, as (what, names): ('fsync', the temp's), ('rename', the temp's, the file's) and
	('sync folder', the folder's path). Each call goes through to the real one.
	'''
	events = []
	real_fsync, real_rename, real_folder = rv.fsync_path, os.rename, rv.fsync_vault_folder
	def fsync_path(path, folder=False):
		if sys._getframe(1).f_code.co_name == 'keep_inner_mounts_file':
			events.append(('fsync', os.path.basename(path)))
		return real_fsync(path, folder)
	def rename(source, target, *args, **kwargs):
		if sys._getframe(1).f_code.co_name == 'keep_inner_mounts_file':
			events.append(('rename', os.path.basename(source), os.path.basename(target)))
		return real_rename(source, target, *args, **kwargs)
	def fsync_vault_folder(path, *args, **kwargs):
		if sys._getframe(1).f_code.co_name == 'keep_inner_mounts_file':
			events.append(('sync folder', path))
		return real_folder(path, *args, **kwargs)
	monkeypatch.setattr(rv, 'fsync_path', fsync_path)
	monkeypatch.setattr(os, 'rename', rename)
	monkeypatch.setattr(rv, 'fsync_vault_folder', fsync_vault_folder)
	return events


def test_the_file_is_synced_before_its_rename_and_the_job_vault_after_it_and_only_when_the_set_changes(tmp_path, monkeypatch):
	# fails on 1fdbdd6 at the folder's sync, which it never made (the rename was left to the commit's flush, which runs only when the batch
	# placed a copy): the temp's data is on the disk before the rename that makes it the file, and the job vault's folder after it, so a
	# power cut keeps the old file or the new one, whichever commit follows. A call whose set the file holds does none of it, and leaves the
	# file as it is (the same inode and time): a commit that leaves the set as it was costs one read
	events = watch_the_file_writes(monkeypatch)
	job_vault = str(tmp_path)
	rv.keep_inner_mounts_file(job_vault, ['disk/'])
	assert len(events) == 3 and events[0][0] == 'fsync' and events[0][1].startswith(INNER_MOUNTS + '.tmp-')
	assert events[1] == ('rename', events[0][1], INNER_MOUNTS) and events[2] == ('sync folder', job_vault)
	before = os.lstat(tmp_path / INNER_MOUNTS)
	del events[:]
	for _ in range(3):
		rv.keep_inner_mounts_file(job_vault, ['disk/'])
	assert events == []
	same = os.lstat(tmp_path / INNER_MOUNTS)
	assert (same.st_ino, same.st_mtime_ns) == (before.st_ino, before.st_mtime_ns)
	rv.keep_inner_mounts_file(job_vault, [])
	assert [event[0] for event in events] == ['fsync', 'rename', 'sync folder']
	assert os.lstat(tmp_path / INNER_MOUNTS).st_ino != before.st_ino and (tmp_path / INNER_MOUNTS).read_bytes() == EMPTY_SET


def test_a_folder_sync_that_fails_after_the_rename_fails_the_attempt_naming_the_file(tmp_path, monkeypatch):
	# fails on 1fdbdd6, which makes no such sync: the rename is done, so the file holds the set and no temp is left, but the set may not
	# last a power cut, so the commit does not go on (JobFailure, naming the file and the error)
	def failing(path, *args, **kwargs):
		raise OSError(errno.EIO, os.strerror(errno.EIO), path)
	monkeypatch.setattr(rv, 'fsync_vault_folder', failing)
	with pytest.raises(rv.JobFailure) as failed:
		rv.keep_inner_mounts_file(str(tmp_path), ['disk/'])
	assert str(tmp_path / INNER_MOUNTS) in failed.value.reason and 'Input/output error' in failed.value.reason
	assert os.listdir(tmp_path) == [INNER_MOUNTS] and rv.read_inner_mounts_file(str(tmp_path)) == ['disk/']


@pytest.mark.parametrize('commit', ['a version', 'no differences'])
def test_a_write_that_fails_after_the_temp_exists_leaves_no_temp_and_the_file_as_it_was(job, monkeypatch, poll_fast, commit):
	# pin: the set changes (an empty inner disk mounted on the existing folder disk/, which gives no differences, and with a version of a.txt
	# changed too) and the write of the temp fails (ENOSPC, once it is made): the attempt fails with JobFailure naming the file and the error,
	# the temp made is removed, the file is as it was, nothing is committed, and in a commit with no differences no transaction was opened
	# (the file is written before begin()); the next attempt commits, and writes the file
	from tests.test_inner_mounts import _fake_mounts
	root_meta_store(monkeypatch)
	seed_monitor(job, {'a.txt': 'a'})
	os.mkdir(os.path.join(job.monitor, 'disk'))
	run_backup(job)
	before = file_bytes(job)
	_fake_mounts(monkeypatch, job, ['disk/'])
	if commit == 'a version':
		write(job, 'a.txt', 'changed')
	begun = []
	begin, real_write = rv.VaultManifest.begin, os.write
	monkeypatch.setattr(rv.VaultManifest, 'begin', lambda self: (begun.append(sys._getframe(1).f_code.co_name), begin(self))[1])
	def no_room(fd, data):
		if sys._getframe(1).f_code.co_name == 'keep_inner_mounts_file':
			raise OSError(errno.ENOSPC, os.strerror(errno.ENOSPC))
		return real_write(fd, data)
	with monkeypatch.context() as full:
		full.setattr(os, 'write', no_room)
		with pytest.raises(rv.JobFailure) as failed:
			run_backup(job)
	assert inner_mounts_file(job) in failed.value.reason and 'No space left' in failed.value.reason
	assert file_bytes(job) == before == EMPTY_SET and len(versions(job)) == 1
	assert [name for name in os.listdir(job.job_vault) if name.startswith(INNER_MOUNTS)] == [INNER_MOUNTS]
	assert 'no_differences' not in begun
	committed = run_backup(job)
	assert len(committed) == (2 if commit == 'a version' else 1)
	assert json.loads(file_bytes(job)) == {'v': 1, 'inner_mounts': ['disk/']}


def test_the_file_holds_the_commits_set_when_its_commit_point_comes(job, monkeypatch, poll_fast):
	# pin: the file is written before the version's commit point (the manifest's commit), so no committed version's record, which says the
	# set lives in the file, is there before the file holds it (a lost manifest reads the newest committed version's record): a vault's
	# first commit (no file yet: the empty set), then one that mounts disk/, then one that leaves it as it is. From the final fix wave (FW5)
	# the file is written after the commit's pool check, so after record_root_meta(): an uncommitted tree's record is read by nothing
	from tests.test_inner_mounts import _fake_mounts
	root_meta_store(monkeypatch)
	seen, real = [], rv.VaultManifest.commit
	def spy(self, *args, **kwargs):
		if sys._getframe(1).f_code.co_name == 'do_backup':
			seen.append(rv.read_inner_mounts_file(job.job_vault))
		return real(self, *args, **kwargs)
	monkeypatch.setattr(rv.VaultManifest, 'commit', spy)
	seed_monitor(job, {'a.txt': 'a', 'disk/f.txt': 'f'})
	run_backup(job)
	_fake_mounts(monkeypatch, job, ['disk/'])
	write(job, 'a.txt', 'changed')
	run_backup(job)
	write(job, 'a.txt', 'changed again')
	run_backup(job)
	assert seen == [[], ['disk/'], ['disk/']]


def test_an_attempt_that_fails_at_the_commits_pool_check_leaves_the_file_as_it_was(job, monkeypatch, poll_fast):
	# fails on 8746d84 (Haiku s-5 1: the file held the attempt's set, written before the commit's pool check): V0 remembers disk/ (an inner
	# disk mounted, the mount table stood in for); the disk is then retired (unmounted, its folder removed), so the next version's set is
	# empty, and the commit's pool check fails (a disk of the pool out, PoolNotReady stood in for: on a pool a folder that disk held looks
	# gone the same way). The attempt commits nothing, and the file still holds disk/, as the vault database does: a set that a disk out of
	# the pool may only have hidden is never written there. The next attempt rolls the batch forward, commits, and writes the empty set
	from tests.test_inner_mounts import _fake_mounts
	root_meta_store(monkeypatch)
	seed_monitor(job, {'a.txt': 'a', 'disk/f.txt': 'f'})
	_fake_mounts(monkeypatch, job, ['disk/'])
	run_backup(job)
	assert rv.read_inner_mounts_file(job.job_vault) == ['disk/']
	_fake_mounts(monkeypatch, job, [])
	shutil.rmtree(os.path.join(job.monitor, 'disk'))
	write(job, 'a.txt', 'changed')
	real_require, checks = rv.PoolGuard.require, []
	def require(self):
		if sys._getframe(1).f_code.co_name == 'do_backup':
			checks.append(1)
			if len(checks) == 1:
				raise rv.PoolNotReady('a disk of the pool is out, for the test')
		return real_require(self)
	with monkeypatch.context() as out:
		out.setattr(rv.PoolGuard, 'require', require)
		with pytest.raises(rv.PoolNotReady):
			run_backup(job, OrderedDict([event_entry(job, 'a.txt', 'modify')]))
	assert len(checks) == 1 and len(versions(job)) == 1
	assert rv.read_inner_mounts_file(job.job_vault) == ['disk/']
	committed = run_backup(job)
	assert len(committed) == 2 and open(os.path.join(committed[1], 'a.txt')).read() == 'changed'
	assert rv.read_inner_mounts_file(job.job_vault) == []


def test_commits_that_leave_the_set_as_it_was_leave_the_file_as_it_is(job, monkeypatch, poll_fast):
	# pin: the cost rule (spec section 4.1): a version commit and one with no differences, with the set as the file holds it, write no file
	# (the same inode and time, the same bytes); a commit that moves the set does, whatever the commit's kind
	from tests.test_inner_mounts import _fake_mounts
	root_meta_store(monkeypatch)
	seed_monitor(job, {'a.txt': 'a'})
	os.mkdir(os.path.join(job.monitor, 'disk'))
	run_backup(job)
	first = os.lstat(inner_mounts_file(job))
	write(job, 'a.txt', 'changed')
	assert len(run_backup(job)) == 2
	assert len(run_backup(job)) == 2
	same = os.lstat(inner_mounts_file(job))
	assert (same.st_ino, same.st_mtime_ns) == (first.st_ino, first.st_mtime_ns) and file_bytes(job) == EMPTY_SET
	_fake_mounts(monkeypatch, job, ['disk/'])
	assert len(run_backup(job)) == 2
	moved = os.lstat(inner_mounts_file(job))
	assert moved.st_ino != first.st_ino and json.loads(file_bytes(job)) == {'v': 1, 'inner_mounts': ['disk/']}
	write(job, 'a.txt', 'once more')
	assert len(run_backup(job)) == 3
	assert os.lstat(inner_mounts_file(job)).st_ino == moved.st_ino


@pytest.mark.parametrize('commit', ['a version', 'no differences'])
@pytest.mark.parametrize('left', ['another set', 'none', 'no JSON'])
def test_a_stale_file_is_written_again_at_the_next_commit(job, monkeypatch, poll_fast, commit, left):
	# fails on eaae488 (no file): a file written by hand with another set, none there (as a vault 0.55.6 committed last has none), and one
	# that cannot be decoded are each written again by the next commit that records the set, a version's or one with no differences
	root_meta_store(monkeypatch)
	seed_monitor(job, {'a.txt': 'a'})
	run_backup(job)
	assert file_bytes(job) == EMPTY_SET
	if left == 'another set':
		by_hand(job, '{"v": 1, "inner_mounts": ["x/"]}')
	elif left == 'none':
		lose_the_file(job)
	else:
		by_hand(job, '{"v": 1,')
	if commit == 'a version':
		write(job, 'a.txt', 'changed')
	assert len(run_backup(job)) == (2 if commit == 'a version' else 1)
	assert file_bytes(job) == EMPTY_SET


def test_the_set_is_read_from_the_manifest_then_the_file_then_the_record(job, monkeypatch):
	# fails on eaae488, which reads the record where the manifest has none: the file comes between them. A 0.55.6 record (no
	# xattrs_left_out) gives its set, or none with no field; any 0.55.7 one (it has the field), whatever else it holds, says the set
	# lived in the file, which is not there: JobFailure, the spec's text. A file there that cannot be read or decoded stops it too,
	# naming the file and the error, whatever the record says. The manifest's set is taken first, whatever the file holds
	store, writes = root_meta_store(monkeypatch)
	os.makedirs(job.job_vault, exist_ok=True)
	version = os.path.join(job.job_vault, 'V0--2030-01-01_00-00-00_-0800')
	os.mkdir(version)
	def record(**fields):
		meta = {'v': 1, 'uid': 1, 'gid': 2, 'mode': 0o750, 'atime_ns': 3, 'mtime_ns': 4, 'xattrs': {}}
		meta.update(fields)
		store[os.path.realpath(version)] = json.dumps(meta).encode()
	manifest = rv.VaultManifest(job.job_vault)
	try:
		record(inner_mounts=['r/'])
		by_hand(job, '{"v": 1, "inner_mounts": ["f/"]}')
		assert rv.remembered_inner_mounts(manifest, version) == ['f/']
		by_hand(job, '{"v": 1, "inner_mounts": []}')
		assert rv.remembered_inner_mounts(manifest, version) == []
		lose_the_file(job)
		assert rv.remembered_inner_mounts(manifest, version) == ['r/']
		record()
		assert rv.remembered_inner_mounts(manifest, version) == []
		# a 0.55.7 record is no answer, an empty set in it (0.55.7 writes none) included
		for fields in ({'xattrs_left_out': False}, {'xattrs_left_out': True}, {'xattrs_left_out': False, 'inner_mounts': []}):
			record(**fields)
			with pytest.raises(rv.JobFailure) as stopped:
				rv.remembered_inner_mounts(manifest, version)
			assert stopped.value.reason == lost_set_text(job)
		# no version: nothing to read past the file
		assert rv.remembered_inner_mounts(manifest, None) == []
		record(inner_mounts=['r/'])
		for bad, error in (('{"v": 1,', 'Expecting'), ('{"v": 2, "inner_mounts": []}', 'not a version 1 record'), (None, 'Is a directory')):
			if bad is None:
				os.remove(inner_mounts_file(job))
				os.mkdir(inner_mounts_file(job))
			else:
				by_hand(job, bad)
			with pytest.raises(rv.JobFailure) as stopped:
				rv.remembered_inner_mounts(manifest, version)
			reason = stopped.value.reason
			assert reason.startswith(f'{inner_mounts_file(job)} cannot be read (') and error in reason
			assert reason.endswith('and the vault database lost the inner mount points it held: which inner disks are unmounted cannot be told; mount the job\'s inner disks, then write {"v": 1, "inner_mounts": []} into it to go on')
		manifest.begin()
		manifest.set_inner_mounts(['m/'])
		manifest.commit()
		assert rv.remembered_inner_mounts(manifest, version) == ['m/']
	finally:
		manifest.close()


def test_a_0556_record_with_the_set_pauses_the_disk_and_the_next_commit_writes_the_file(job, monkeypatch, poll_fast):
	# fails on eaae488 at the file, which it never writes: a vault 0.55.6 committed last (its V0's record holds the set, no file there)
	# loses its database while disk/ is unmounted: the record's set pauses disk/, the new version keeps its files, and that commit
	# writes the file with the set and a record of its own, which leaves the set to the file
	from tests.test_inner_mounts import _lines
	store, writes = root_meta_store(monkeypatch)
	a_vault_whose_manifest_is_lost_with_its_inner_disk_unmounted(job, monkeypatch)
	v0 = versions(job)[0].path
	old = json.loads(store[os.path.realpath(v0)])
	old.pop('xattrs_left_out', None)
	old['inner_mounts'] = ['disk/']
	store[os.path.realpath(v0)] = json.dumps(old, separators=(',', ':')).encode()
	lose_the_file(job)
	lines = _lines(monkeypatch)
	committed = run_backup(job)
	assert len(committed) == 2 and holds_the_disk(committed[1]) and PAUSED_LINE in lines
	assert json.loads(file_bytes(job)) == {'v': 1, 'inner_mounts': ['disk/']}
	new = json.loads(store[os.path.realpath(committed[1])])
	assert 'inner_mounts' not in new and new['xattrs_left_out'] is False


def test_a_lost_manifest_and_file_stop_a_vault_with_no_inner_mount_too_until_the_empty_set_is_written(job, monkeypatch, poll_fast):
	# fails on 1fdbdd6 at its own check that V0's record holds no "inner_mounts" (1fdbdd6 wrote [] there for an empty set, and went on
	# over a double loss): V0 of a job with no inner mount;
	# the vault database and the file lost: no record says the set was empty (a commit with no differences moves the set and writes none,
	# so a marker could be stale), so the attempt fails with the spec's text, naming the file, and commits nothing; the empty set written
	# by hand, as the line says, goes on (the file holds that set still, as its set is the commit's)
	store, writes = root_meta_store(monkeypatch)
	seed_monitor(job, {'a.txt': 'a'})
	v0 = run_backup(job)[-1]
	record = json.loads(store[os.path.realpath(v0)])
	assert record['xattrs_left_out'] is False and 'inner_mounts' not in record
	remove_the_manifest(job)
	lose_the_file(job)
	write(job, 'a.txt', 'changed')
	with pytest.raises(rv.JobFailure) as stopped:
		run_backup(job)
	assert stopped.value.reason == lost_set_text(job) and len(versions(job)) == 1
	by_hand(job, '{"v": 1, "inner_mounts": []}')
	committed = run_backup(job)
	assert len(committed) == 2 and open(os.path.join(committed[1], 'a.txt')).read() == 'changed'
	assert rv.read_inner_mounts_file(job.job_vault) == []


def test_a_set_moved_by_a_commit_with_no_differences_is_not_lost_to_a_stale_record_over_a_lost_manifest_and_file(job, monkeypatch, poll_fast):
	# fails on 1fdbdd6, whose V0 record says "inner_mounts": [] and is not written again by a commit with no differences (DID NOT RAISE, and
	# disk/ then unpaused): disk/ is an empty folder in V0; an empty inner disk is mounted on it (the mount table stood in for), which gives no
	# differences and moves the set to disk/; then the disk is unmounted with the vault database and the file lost: V0's record says nothing
	# of the set, so the attempt stops, as for any 0.55.7 record, and commits nothing
	from tests.test_inner_mounts import _fake_mounts
	store, writes = root_meta_store(monkeypatch)
	seed_monitor(job, {'a.txt': 'a'})
	os.mkdir(os.path.join(job.monitor, 'disk'))
	run_backup(job)
	_fake_mounts(monkeypatch, job, ['disk/'])
	assert len(run_backup(job)) == 1
	assert json.loads(file_bytes(job)) == {'v': 1, 'inner_mounts': ['disk/']}
	_fake_mounts(monkeypatch, job, [])
	remove_the_manifest(job)
	lose_the_file(job)
	with pytest.raises(rv.JobFailure) as stopped:
		run_backup(job)
	assert stopped.value.reason == lost_set_text(job) and len(versions(job)) == 1


def test_a_lost_manifest_and_file_with_a_record_that_left_the_set_to_the_file_fail_until_the_empty_set_is_written(job, monkeypatch, poll_fast):
	# fails on eaae488, whose record holds disk/ and goes on: V0 with disk/ mounted keeps the set in the file and none in its record; the
	# vault database and the file lost, disk/ unmounted: FAILED with the spec's text, naming the file, at every attempt, and nothing is
	# committed. The way out the line names: mount the job's inner disks, write {"v": 1, "inner_mounts": []} into it, and the backup goes
	# on, disk/'s files backed up, the file holding disk/ again
	store, writes = root_meta_store(monkeypatch)
	mount = a_vault_whose_manifest_is_lost_with_its_inner_disk_unmounted(job, monkeypatch)
	lose_the_file(job)
	for _ in range(2):
		with pytest.raises(rv.JobFailure) as stopped:
			run_backup(job)
		assert stopped.value.reason == lost_set_text(job)
		assert len(versions(job)) == 1
	mount()
	by_hand(job, '{"v": 1, "inner_mounts": []}')
	committed = run_backup(job)
	assert len(committed) == 2 and holds_the_disk(committed[1]) and open(os.path.join(committed[1], 'a.txt')).read() == 'changed'
	assert json.loads(file_bytes(job)) == {'v': 1, 'inner_mounts': ['disk/']}


def test_a_temp_of_the_file_a_kill_left_is_removed_by_the_scan(job, monkeypatch, poll_fast):
	# fails on eaae488, whose scan does not know it: a temp (a file) a kill left before its rename goes, with one line, as a pruning
	# secret's temp does; a folder of that name is not one of ours and stays, and so does the file itself
	from tests.test_inner_mounts import _lines
	seed_monitor(job, {'a.txt': 'a'})
	run_backup(job)
	temp = inner_mounts_file(job) + '.tmp-0123456789abcdef'
	with open(temp, 'w', encoding='utf-8') as f:
		f.write('{"v": 1, "inner')
	folder = inner_mounts_file(job) + '.tmp-folder'
	os.mkdir(folder)
	lines = _lines(monkeypatch)
	assert list(rv.get_vault_info(job.job_vault).vault_info_dict) == [0]
	assert not os.path.lexists(temp) and os.path.isdir(folder)
	assert [line for line in lines if temp in line] == [f'Removing unfinished inner mount points file: {temp}']
	assert file_bytes(job) == EMPTY_SET


# ---- round 0.55.7, spec 8: the monitored folder's own metadata makes a version ------------------------------------------------------

ROOT_CHANGED = "The monitored folder's own metadata changed: making a version of it"


def the_start(job):
	'''The job's backuper as the daemon starts it, with no watcher, until the start's full comparison has ended; the versions then.'''
	import threading
	from tests.harness import wait_until
	queue, lock, flag = rv.ChangeEventQueue(job.monitor), threading.Lock(), threading.Event()
	control = rv.JobControl(job.job_name)
	control.start_attempt()
	compared = threading.Event()
	real = rv.do_backup
	def do_backup(*args, **kwargs):
		try:
			return real(*args, **kwargs)
		finally:
			compared.set()
	with pytest.MonkeyPatch.context() as patch:
		patch.setattr(rv, 'do_backup', do_backup)
		thread = threading.Thread(target=rv.backuper, args=(job.job_name, queue, lock, job.monitor, job.vault, 'N/A', flag),
			kwargs=dict(job=control), daemon=True)
		thread.start()
		try:
			wait_until(compared.is_set, message="the start's comparison did not end")
		finally:
			rv.GREEN_LIGHT.clear()
			thread.join(timeout=10)
			rv.GREEN_LIGHT.set()
	assert not thread.is_alive() and control.should_run()
	return versions(job)


def change_rows(version):
	return [(row.event, row.path) for row in rv.iter_change_list(version.change_list)]


def test_the_check_compares_the_roots_owner_mode_mtime_and_attributes_with_the_record(job, monkeypatch):
	# fails on 68cdc43 (no root_meta_changed()): the root's own owner, mode, mtime and extended attributes against the record a version folder
	# keeps, never its atime; read through a link to it as the record is; the attributes left out when the record says so, and counted for a
	# 0.55.6 record, which says nothing; no difference with no record, or while the job's last record write failed; and a difference with
	# an undecodable record, whose batch then names the root and replaces it (from the final fix wave, FW3), and with a root that cannot be
	# read, whose batch then takes the locks and reads it there (from the residual pass, RP2: fails on c02712e at the last line, no
	# difference) (spec 8)
	from tests.test_moves_then_changes import user_xattrs_or_skip
	user_xattrs_or_skip(job.monitor)
	store, writes = root_meta_store(monkeypatch)
	version = a_version_folder(job)
	changed = lambda monitor=job.monitor: rv.root_meta_changed(monitor, version, job.root)
	assert not changed()
	assert rv.record_root_meta(job.monitor, version)
	kept = rv.load_root_meta(version)
	other = a_mode_other_than(job.monitor)
	assert not changed()
	st = os.lstat(job.monitor)
	os.utime(job.monitor, ns=(st.st_atime_ns + 10 ** 10, st.st_mtime_ns))
	assert not changed()
	os.chmod(job.monitor, other)
	assert changed()
	os.chmod(job.monitor, kept.mode)
	os.utime(job.monitor, ns=(st.st_atime_ns, st.st_mtime_ns + 10 ** 9))
	assert changed()
	os.utime(job.monitor, ns=(st.st_atime_ns, st.st_mtime_ns))
	assert not changed()
	os.setxattr(job.monitor, 'user.top', b'1')
	assert changed()
	link = os.path.join(job.root, 'link')
	os.symlink(job.monitor, link)
	store[os.path.realpath(version)] = rv.encode_root_meta(kept._replace(xattrs={}, xattrs_left_out=True))
	assert not changed() and not changed(link)
	store[os.path.realpath(version)] = rv.encode_root_meta(kept._replace(xattrs={}, xattrs_left_out=None))
	assert changed()
	os.removexattr(job.monitor, 'user.top')
	store[os.path.realpath(version)] = rv.encode_root_meta(kept)
	assert not changed() and not changed(link)
	assert stat.S_IMODE(os.lstat(link).st_mode) != kept.mode
	os.chmod(job.monitor, other)
	assert changed() and changed(link)
	rv.ROOT_META_TROUBLE[(job.monitor, job.root)] = 'trimmed'
	assert changed()
	rv.ROOT_META_TROUBLE[(job.monitor, job.root)] = 'failed'
	assert not changed() and changed(link)
	del rv.ROOT_META_TROUBLE[(job.monitor, job.root)]
	store[os.path.realpath(version)] = b'{"v": 1,'
	assert changed()
	del store[os.path.realpath(version)]
	assert not changed()
	store[os.path.realpath(version)] = rv.encode_root_meta(kept)
	assert changed(os.path.join(job.root, 'gone'))


def test_the_check_sees_a_changed_owner_a_lost_attribute_and_a_changed_value(job, monkeypatch):
	# pin: the root's owner and group, which uid 65534 cannot chown, stood in by the record (a record one id further is a root that was
	# chowned); the attributes by name and by value, a name the record holds that the root lost as well as one the record lacks. A build that
	# leaves the owner out of the comparison, or compares the attributes' names only, makes no version for a chown or a changed value
	from tests.test_moves_then_changes import user_xattrs_or_skip
	user_xattrs_or_skip(job.monitor)
	store, writes = root_meta_store(monkeypatch)
	os.setxattr(job.monitor, 'user.top', b'1')
	version = a_version_folder(job)
	changed = lambda: rv.root_meta_changed(job.monitor, version, job.root)
	assert rv.record_root_meta(job.monitor, version)
	kept = rv.load_root_meta(version)
	assert kept.xattrs == {'user.top': b'1'} and not changed()
	for field in ('uid', 'gid'):
		store[os.path.realpath(version)] = rv.encode_root_meta(kept._replace(**{field: getattr(kept, field) + 1}))
		assert changed(), field
	store[os.path.realpath(version)] = rv.encode_root_meta(kept)
	assert not changed()
	os.setxattr(job.monitor, 'user.top', b'2')
	assert changed()
	os.setxattr(job.monitor, 'user.top', b'1')
	assert not changed()
	os.removexattr(job.monitor, 'user.top')
	assert changed()
	store[os.path.realpath(version)] = rv.encode_root_meta(kept._replace(xattrs={}))
	assert not changed()
	os.setxattr(job.monitor, 'user.other', b'1')
	assert changed()


def test_the_checks_reading_of_the_root_leaves_out_the_records_own_names_and_a_name_removed_since_its_listing(job, monkeypatch):
	# pin: a name under trusted.reverberator. on the root (the daemon's own, as root lists them; uid 65534 cannot set one, so os.listxattr
	# and os.getxattr give it) is no attribute of the root: not in what root_meta_now() reads, so no difference, and not a record's. A name
	# listed and gone before its read (ENODATA) is skipped, where any other error is a read of the root that fails (the check then answers
	# a difference, and the batch reads the root again under the locks): no difference with such a name listed, and a chmod the check
	# must still see
	store, writes = root_meta_store(monkeypatch)
	version = a_version_folder(job)
	changed = lambda: rv.root_meta_changed(job.monitor, version, job.root)
	assert rv.record_root_meta(job.monitor, version)
	kept = rv.load_root_meta(version)
	root = os.path.realpath(job.monitor)
	listed, got = os.listxattr, os.getxattr
	def listxattr(path, *args, **kwargs):
		if os.path.realpath(path) != root:
			return listed(path, *args, **kwargs)
		# the root's listing is stood in for whole, so the test does not depend on the filesystem keeping extended attributes (one that
		# does not answers ENOTSUP, which the daemon reads as none)
		try:
			names = listed(path, *args, **kwargs)
		except OSError as e:
			if e.errno not in (errno.ENOTSUP, errno.ENOSYS):
				raise
			names = []
		return [*names, rv.ROOT_META_PREFIX + 'other', 'user.gone']
	def getxattr(path, name, *args, **kwargs):
		if name == 'user.gone':
			raise OSError(errno.ENODATA, os.strerror(errno.ENODATA), path)
		if name == rv.ROOT_META_PREFIX + 'other':
			return b'x'
		return got(path, name, *args, **kwargs)
	monkeypatch.setattr(os, 'listxattr', listxattr)
	monkeypatch.setattr(os, 'getxattr', getxattr)
	assert rv.root_meta_now(job.monitor).xattrs == kept.xattrs
	assert not changed()
	os.chmod(job.monitor, a_mode_other_than(job.monitor))
	assert changed()
	rv.record_root_meta(job.monitor, version)
	assert rv.load_root_meta(version).xattrs == kept.xattrs and not changed()


def test_a_chmod_while_the_daemon_is_down_makes_a_version_at_the_start(job, monkeypatch, poll_fast):
	# fails on 68cdc43: the start's full comparison compared the root only as the whole tree, so with nothing else changed it made no
	# version. Now it checks the root against the newest version's record: one version with no entries, its record holding the new mode,
	# one line, the root's 'attrib' row; the next start makes none
	from tests.test_restore_lock import _logged_lines
	store, writes = root_meta_store(monkeypatch)
	seed_monitor(job, {'sub/f.txt': 'a'})
	run_backup(job)
	mode = a_mode_other_than(job.monitor)
	os.chmod(job.monitor, mode)
	lines = _logged_lines(monkeypatch)
	assert len(the_start(job)) == 2
	newest = versions(job)[-1]
	record = rv.load_root_meta(newest.path)
	assert (record.mode, record.mtime_ns) == (mode, os.lstat(job.monitor).st_mtime_ns)
	assert lines.count(ROOT_CHANGED) == 1
	assert change_rows(newest) == [('attrib', job.monitor + '/')]
	assert open(os.path.join(newest.path, 'sub', 'f.txt')).read() == 'a'
	assert len(the_start(job)) == 2 and lines.count(ROOT_CHANGED) == 1


def test_a_chmod_and_a_new_file_while_the_daemon_is_down_make_one_version_naming_both(job, monkeypatch, poll_fast):
	# fails on f9a54df: the start's full comparison asked the root only where it found nothing else, so the version of the new file held the
	# root's new mode in its record but no line of the change and no root row. Now a full comparison checks the root with or without
	# entries: one version, one line, the file's row, then the root's; the next start makes none
	from tests.test_restore_lock import _logged_lines
	store, writes = root_meta_store(monkeypatch)
	seed_monitor(job, {'sub/f.txt': 'a'})
	run_backup(job)
	mode = a_mode_other_than(job.monitor)
	os.chmod(job.monitor, mode)
	write(job, 'new.txt', 'n')
	lines = _logged_lines(monkeypatch)
	assert len(the_start(job)) == 2
	newest = versions(job)[-1]
	assert rv.load_root_meta(newest.path).mode == mode
	assert lines.count(ROOT_CHANGED) == 1
	assert change_rows(newest) == [('create', job.monitor + '/new.txt'), ('attrib', job.monitor + '/')]
	assert open(os.path.join(newest.path, 'new.txt')).read() == 'n'
	assert len(the_start(job)) == 2 and lines.count(ROOT_CHANGED) == 1


@pytest.mark.parametrize('changed', [True, False])
def test_a_batch_naming_the_root_whose_other_entries_the_look_dropped_makes_a_version_of_the_root_or_none(job, monkeypatch, poll_fast, changed):
	# pin: a batch of a file's change whose events also named the root (TouchedScopes.root), and whose entry the look under the locks drops
	# (a disk that went during the wait, stood in for by clearing the entries at that look; the scopes name no file, as the verification
	# would compare a.txt and add its own row). The root, as the batch's reading after that look finds it, decides: a chmod of it makes one
	# version, whose only row is the root's, and the file's change is left to the next comparison; a root as its record holds it makes
	# none, and the locks are let go before the line that says so
	from tests.test_restore_lock import _logged_lines
	store, writes = root_meta_store(monkeypatch)
	seed_monitor(job, {'a.txt': 'a'})
	run_backup(job)
	if changed:
		os.chmod(job.monitor, a_mode_other_than(job.monitor))
	write(job, 'a.txt', 'a1')
	order = []
	real_drop, real_release = rv.drop_unmounted_entries, rv.BackupLocks.release
	def drop(entries, job_name, monitor_path, root_mount, remembered, table, skip, paused, walk, *args, **kwargs):
		result = real_drop(entries, job_name, monitor_path, root_mount, remembered, table, skip, paused, walk, *args, **kwargs)
		if walk == 'wait for the locks':
			entries.clear()
		return result
	def release(self):
		order.append('released')
		return real_release(self)
	lines = _logged_lines(monkeypatch)
	log = rv.backuperTeeLogToTl
	monkeypatch.setattr(rv, 'backuperTeeLogToTl', lambda path, message, *args, **kwargs: (order.append(str(message)), log(path, message, *args, **kwargs))[1])
	monkeypatch.setattr(rv, 'drop_unmounted_entries', drop)
	monkeypatch.setattr(rv.BackupLocks, 'release', release)
	got = run_backup(job, OrderedDict([event_entry(job, 'a.txt', 'modify')]), touched=rv.TouchedScopes([], [], root=True))
	assert len(got) == (2 if changed else 1)
	if changed:
		assert lines.count(ROOT_CHANGED) == 1
		assert change_rows(versions(job)[-1]) == [('attrib', job.monitor + '/')]
		assert open(os.path.join(got[-1], 'a.txt')).read() == 'a'
	else:
		assert ROOT_CHANGED not in lines and 'No differences after delta; skipping new version' in lines
		assert order.index('released') < order.index('No differences after delta; skipping new version')


def test_a_root_whose_record_left_its_attributes_out_makes_no_version_while_unchanged(job, monkeypatch, poll_fast):
	# pin: a root whose user.big of 3000 bytes does not fit (a limit of 3,500 bytes) has a record without its attributes ("xattrs_left_out":
	# true): a start's full comparison leaves the attributes out of the check, and makes no version for a root as the record holds it
	from tests.test_moves_then_changes import user_xattrs_or_skip
	user_xattrs_or_skip(job.monitor)
	store, writes = root_meta_store(monkeypatch, limit=3500)
	a_root_with_v0(job, **{'user.big': b'x' * 3000})
	assert rv.load_root_meta(versions(job)[0].path).xattrs == {}
	for _ in range(2):
		assert len(the_start(job)) == 1


def test_a_record_0556_trimmed_makes_one_version_at_the_first_full_comparison(job, monkeypatch, poll_fast):
	# fails on 68cdc43 (no version): a record 0.55.6 trimmed for room holds no attributes and says nothing of leaving them out, so it reads as a
	# root without attributes: the first start after the upgrade makes one version for a top folder whose attributes did not fit (spec 8,
	# Calls to confirm), whose record says it left them out, and the next start none
	from tests.test_moves_then_changes import user_xattrs_or_skip
	user_xattrs_or_skip(job.monitor)
	store, writes = root_meta_store(monkeypatch, limit=3500)
	v0 = a_root_with_v0(job, **{'user.big': b'x' * 3000})
	store[os.path.realpath(v0)] = rv.encode_root_meta(rv.load_root_meta(v0)._replace(xattrs={}, xattrs_left_out=None))
	assert len(the_start(job)) == 2
	assert rv.load_root_meta(versions(job)[-1].path).xattrs_left_out is True
	assert len(the_start(job)) == 2


def failing_record_writes(monkeypatch, times=None):
	'''
	os.setxattr of the root's record failing (EIO) for the caller record_root_meta, the commit's write, at its first times calls (at every
	call with None); the hand-over's copy of the record onto the new version works. Wraps the os.setxattr current at its setup (root_meta_store()'s).
	Returns the paths of those calls, failed or not.
	'''
	stored, calls = os.setxattr, []
	def failing(path, name, *args, **kwargs):
		if name == rv.ROOT_META_XATTR and sys._getframe(1).f_code.co_name == 'record_root_meta':
			calls.append(path)
			if times is None or len(calls) <= times:
				raise OSError(errno.EIO, os.strerror(errno.EIO), path)
		return stored(path, name, *args, **kwargs)
	monkeypatch.setattr(os, 'setxattr', failing)
	return calls


def orphan_trees(job):
	'''The version folders of job's vault that no change list names (a failed attempt's tree, which the next attempt rolls forward or removes).'''
	kept = {version.name for version in versions(job)}
	folders = [os.path.join(job.job_vault, name) for name in sorted(os.listdir(job.job_vault)) if rv.vault_version_number(name) is not None and name not in kept]
	# a change list's name parses as its version's number too
	return [folder for folder in folders if os.path.isdir(folder) and not os.path.islink(folder)]


def root_record_reason(job, version_folder):
	'''FAILED's reason for a fresh batch of nothing but the root's change whose record cannot be written on version_folder (spec 8).'''
	return (f"cannot write the record of {job.monitor}'s own metadata on {version_folder} ({rv.ROOT_META_XATTR}), and the backup holds nothing "
		f'else; the next attempt goes on with it{rv.KEEP_CUT_FOLDER}')


def two_versions_and_a_chmod(job):
	'''V0 of sub/f.txt and V1 of its write, then a chmod of the root, which the next batch reads. The mode.'''
	seed_monitor(job, {'sub/f.txt': 'a'})
	run_backup(job)
	one_file_batch(job, 0)
	mode = a_mode_other_than(job.monitor)
	os.chmod(job.monitor, mode)
	return mode


def test_a_root_whose_record_cannot_be_written_twice_makes_one_empty_version_a_run(job, monkeypatch, poll_fast):
	# FAILS: 0.55.8 commits an empty V2 at the first attempt (DID NOT RAISE). 0.55.7's test of one version a run, rewritten for spec 8: V0,
	# V1, Keep N 2, a chmod of the root, and the record's write at the commit failing every time (EIO; the hand-over's copy works). The
	# first attempt fails with the new reason, V0 pruned, its tree left; the next rolls that tree forward, its write failing again, into V2
	# as 0.55.8 commits it: an empty list and V1's record. The record's line is said once over both. While the job's last write failed, a
	# comparison makes none; after a restart (ROOT_META_TROUBLE empty) one failed attempt again, then one more empty version, a restart
	# between that attempt and its retry included: a roll-forward is never failed for the record, its mark clear or not
	from tests.test_restore_lock import _logged_lines
	store, writes = root_meta_store(monkeypatch)
	two_versions_and_a_chmod(job)
	first = rv.load_root_meta(versions(job)[-1].path)
	calls = failing_record_writes(monkeypatch)
	lines = _logged_lines(monkeypatch)
	cannot_keep = lambda: sum('Cannot keep the metadata' in line for line in lines)
	with pytest.raises(rv.JobFailure) as failed:
		run_backup(job, keep_n_versions=2)
	[orphan] = orphan_trees(job)
	assert failed.value.reason == root_record_reason(job, orphan) and not failed.value.permanent
	assert [version.number for version in versions(job)] == [1] and cannot_keep() == 1
	assert len(run_backup(job, keep_n_versions=2)) == 2 and any(line.startswith('Rolling forward ') for line in lines)
	kept = versions(job)
	assert [version.number for version in kept] == [1, 2] and kept[1].path == orphan
	assert rv.load_root_meta(kept[1].path) == first and change_rows(kept[1]) == []
	assert ROOT_CHANGED not in lines and cannot_keep() == 1 and len(calls) == 2
	assert len(run_backup(job, keep_n_versions=2)) == 2 and len(calls) == 2
	rv.ROOT_META_TROUBLE.clear()
	with pytest.raises(rv.JobFailure) as failed:
		run_backup(job, keep_n_versions=2)
	[orphan] = orphan_trees(job)
	assert failed.value.reason == root_record_reason(job, orphan) and [version.number for version in versions(job)] == [2]
	rv.ROOT_META_TROUBLE.clear()
	assert len(run_backup(job, keep_n_versions=2)) == 2
	kept = versions(job)
	assert [version.number for version in kept] == [2, 3] and rv.load_root_meta(kept[1].path) == first and change_rows(kept[1]) == []
	assert len(run_backup(job, keep_n_versions=2)) == 2 and not orphan_trees(job)
	assert ROOT_CHANGED not in lines and cannot_keep() == 3


def test_a_root_given_through_a_link_makes_no_version_when_unchanged(job, monkeypatch, poll_fast):
	# pin, Review Focus 1: the job's monitored path is a link to the folder. The record is the folder's (record_root_meta() follows the
	# link), and so is the check at a start's full comparison: the link's own mode and times, which differ from the folder's, make no version
	store, writes = root_meta_store(monkeypatch)
	seed_monitor(job, {'sub/f.txt': 'a'})
	link = os.path.join(job.root, 'link')
	os.symlink(job.monitor, link)
	linked = job._replace(monitor=link)
	run_backup(linked)
	assert rv.load_root_meta(versions(job)[0].path).mode == stat.S_IMODE(os.lstat(job.monitor).st_mode) != stat.S_IMODE(os.lstat(link).st_mode)
	for _ in range(2):
		assert len(the_start(linked)) == 1


def test_a_version_for_the_root_pushes_the_oldest_out_under_keep_n_versions(job, monkeypatch, poll_fast):
	# fails on 68cdc43 (no version): the version a change of the root's own metadata makes is a version as any other, so under Keep N
	# Versions (2 here) it prunes the oldest first, and the versions left read as before
	store, writes = root_meta_store(monkeypatch)
	seed_monitor(job, {'a.txt': 'a'})
	run_backup(job)
	write(job, 'a.txt', 'a1')
	run_backup(job, OrderedDict([event_entry(job, 'a.txt', 'modify')]))
	mode = a_mode_other_than(job.monitor)
	os.chmod(job.monitor, mode)
	run_backup(job, keep_n_versions=2)
	kept = versions(job)
	assert [version.number for version in kept] == [1, 2]
	assert rv.load_root_meta(kept[1].path).mode == mode and change_rows(kept[1]) == [('attrib', job.monitor + '/')]
	assert open(os.path.join(kept[0].path, 'a.txt')).read() == open(os.path.join(kept[1].path, 'a.txt')).read() == 'a1'


# ---- fix rounds 2 and 3 (R26, R27): the root's row and line come with the version that keeps the batch's one reading of the root ------------


def test_the_check_takes_the_batchs_reading_and_the_record_keeps_it(job, monkeypatch):
	# design check (fails on c169d14, whose record_root_meta() answered a pair, (True, False)): root_meta_changed() given the batch's reading
	# of the root compares that reading and reads nothing again; the mtime counts only where the caller says the batch compares it; and
	# record_root_meta() keeps the reading it is given, not the root as it is by then, so the record and the answer are of one reading
	store, writes = root_meta_store(monkeypatch)
	version = a_version_folder(job)
	assert rv.record_root_meta(job.monitor, version) is True
	reading = rv.root_meta_now(job.monitor)
	asked = lambda now, mtime=True: rv.root_meta_changed(job.monitor, version, job.root, now, mtime)
	assert not asked(reading)
	os.chmod(job.monitor, a_mode_other_than(job.monitor))
	assert not asked(reading) and asked(rv.root_meta_now(job.monitor), False)
	later = reading._replace(mtime_ns=reading.mtime_ns + 1)
	assert asked(later) and not asked(later, False)
	rv.ROOT_META_TROUBLE[(job.monitor, job.root)] = 'failed'
	assert asked(rv.root_meta_now(job.monitor)) and not rv.root_meta_changed(job.monitor, version, job.root)
	del rv.ROOT_META_TROUBLE[(job.monitor, job.root)]
	assert rv.root_meta_changed(job.monitor, version, job.root)
	assert rv.record_root_meta(job.monitor, version, later) is True
	assert rv.load_root_meta(version) == later != rv.root_meta_now(job.monitor)


def test_attributes_that_grow_past_the_room_make_a_version_that_names_the_root(job, monkeypatch, poll_fast):
	# design check, F1 of fix round 2 (fails on c169d14: an empty change list and no line): a root whose record kept a small attribute gets
	# a user.big of 3000 bytes, which does not fit (a limit of 3,500 bytes). The batch's reading differs from the record, so it makes a
	# version; its record leaves the attributes out, and the version names the root, as the reading, not the trimmed record, is compared.
	# The next batch and the next start make none: the record now says it left them out
	from tests.test_moves_then_changes import user_xattrs_or_skip
	from tests.test_restore_lock import _logged_lines
	user_xattrs_or_skip(job.monitor)
	store, writes = root_meta_store(monkeypatch, limit=3500)
	a_root_with_v0(job, **{'user.small': b'1'})
	assert rv.load_root_meta(versions(job)[0].path).xattrs == {'user.small': b'1'}
	os.setxattr(job.monitor, 'user.big', b'x' * 3000)
	lines = _logged_lines(monkeypatch)
	assert len(run_backup(job, touched=rv.TouchedScopes([], [], root=True))) == 2
	newest = versions(job)[-1]
	assert rv.load_root_meta(newest.path).xattrs_left_out is True
	assert change_rows(newest) == [('attrib', job.monitor + '/')] and lines.count(ROOT_CHANGED) == 1
	assert len(run_backup(job, touched=rv.TouchedScopes([], [], root=True))) == 2 and len(the_start(job)) == 2
	assert lines.count(ROOT_CHANGED) == 1


def test_a_cut_after_the_roots_record_was_written_leaves_the_roll_forward_to_name_the_root_once(job, monkeypatch, poll_fast):
	# design check, F2 of fix round 2 (fails on c169d14: the cut attempt logs the line, and the roll-forward's version has no root row): a
	# chmod of the root and a write of a file in one batch, cut at the flush, after the tree's record was written. The roll-forward
	# compares its reading of the root with the version before's record, which no cut batch writes over, so its version names the root,
	# and the line comes once, with it
	from tests.test_restore_lock import _logged_lines
	store, writes = root_meta_store(monkeypatch)
	seed_monitor(job, {'a.txt': 'a'})
	run_backup(job)
	mode = a_mode_other_than(job.monitor)
	os.chmod(job.monitor, mode)
	write(job, 'a.txt', 'a1')
	lines = _logged_lines(monkeypatch)
	def cut(*args, **kwargs):
		raise rv.JobFailure("cut for the test, after the root's record was written and before the commit")
	since = len(writes)
	with monkeypatch.context() as patched:
		patched.setattr(rv, 'flush_copies', cut)
		with pytest.raises(rv.JobFailure):
			run_backup(job, OrderedDict([event_entry(job, 'a.txt', 'modify')]), touched=rv.TouchedScopes([], [], root=True))
	assert len(root_meta_writes(writes, since)) == 1 and ROOT_CHANGED not in lines
	assert len(run_backup(job)) == 2
	assert any(line.startswith('Rolling forward ') for line in lines)
	newest = versions(job)[-1]
	assert rv.load_root_meta(newest.path).mode == mode
	assert lines.count(ROOT_CHANGED) == 1
	assert change_rows(newest) == [('modify', job.monitor + '/a.txt'), ('attrib', job.monitor + '/')]
	assert len(run_backup(job)) == 2 and lines.count(ROOT_CHANGED) == 1


def test_a_root_put_back_while_the_locks_are_waited_for_makes_no_version(job, monkeypatch, poll_fast):
	# design check (fails on c169d14: a version with no rows): a chmod of the root alone, put back while the batch waits for the locks
	# (behind a restore, say). The check before the locks saw the change; the batch's reading under them sees the root as its record holds
	# it, so no version is made, where c169d14 made one on the check before the locks alone, whose commit then found the root as its
	# record held it: a version that changed nothing and named nothing
	from tests.test_restore_lock import _logged_lines
	store, writes = root_meta_store(monkeypatch)
	seed_monitor(job, {'a.txt': 'a'})
	run_backup(job)
	was = stat.S_IMODE(os.lstat(job.monitor).st_mode)
	os.chmod(job.monitor, a_mode_other_than(job.monitor))
	lines = _logged_lines(monkeypatch)
	real_take, takes = rv.BackupLocks.take, []
	def take(self, running=None):
		# the first wait is the vault scan's; the second is the batch's, after the check before the locks
		takes.append(1)
		if len(takes) == 2:
			os.chmod(job.monitor, was)
		return real_take(self, running)
	monkeypatch.setattr(rv.BackupLocks, 'take', take)
	assert len(run_backup(job)) == 1 and len(takes) == 2
	assert ROOT_CHANGED not in lines and 'No differences after delta; skipping new version' in lines


@pytest.mark.parametrize('change,event', [('chmod', False), ('chmod', True), ('touch', True), ('touch', False)],
	ids=['a chmod, no root event', "a chmod, the root's event in the batch", "a touch, the root's event in the batch", 'a touch, no root event'])
def test_a_change_of_the_root_that_lands_while_a_batch_copies_is_left_to_the_batch_its_event_brings(job, monkeypatch, poll_fast, change, event):
	# design check (fails on c169d14 in all four cases: its commit read the root again, so the version whose copies the change landed in
	# recorded it, and named it but for the touch with no root event, which no version named). The batch reads the root once, at its
	# look: a chmod or a touch that lands after it is in neither that version's record nor its list, as with any folder, and the
	# change's own event brings the batch that reads it: one more version, which records and names it, the touch too; the batch after
	# that makes none
	from tests.test_restore_lock import _logged_lines
	store, writes = root_meta_store(monkeypatch)
	seed_monitor(job, {'a.txt': 'a'})
	run_backup(job)
	before = rv.load_root_meta(versions(job)[0].path)
	write(job, 'a.txt', 'a1')
	mode = a_mode_other_than(job.monitor)
	real = rv.record_root_meta
	def late(*args):
		# after the batch's reading of the root, before its commit
		if change == 'chmod':
			os.chmod(job.monitor, mode)
		else:
			os.utime(job.monitor, ns=(10 ** 18, 10 ** 18))
		return real(*args)
	monkeypatch.setattr(rv, 'record_root_meta', late)
	lines = _logged_lines(monkeypatch)
	touched = rv.TouchedScopes([], [], root=True) if event else None
	assert len(run_backup(job, OrderedDict([event_entry(job, 'a.txt', 'modify')]), touched=touched)) == 2
	monkeypatch.setattr(rv, 'record_root_meta', real)
	middle = versions(job)[-1]
	record = rv.load_root_meta(middle.path)
	assert record.mode == before.mode and record.mtime_ns != 10 ** 18
	assert ROOT_CHANGED not in lines and change_rows(middle) == [('modify', job.monitor + '/a.txt')]
	assert len(run_backup(job, touched=rv.TouchedScopes([], [], root=True))) == 3
	newest = versions(job)[-1]
	record = rv.load_root_meta(newest.path)
	assert record.mode == mode if change == 'chmod' else record.mtime_ns == 10 ** 18
	assert lines.count(ROOT_CHANGED) == 1 and change_rows(newest) == [('attrib', job.monitor + '/')]
	assert len(run_backup(job, touched=rv.TouchedScopes([], [], root=True))) == 3 and lines.count(ROOT_CHANGED) == 1


def test_a_batch_whose_look_finds_the_root_changed_names_it_though_no_event_of_its_own_named_the_root(job, monkeypatch, poll_fast):
	# pin (passes on c169d14, where the commit's read named it): a chmod of the root made before the look of a batch of a file's write whose
	# events did not name the root (the chmod's own event came after the batch was taken). The batch's reading differs from the record in
	# the mode, so its version records and names the root, the mtime left out as for any batch of named events; the batch the chmod's own
	# event then brings finds the root as its record holds it, and makes none
	from tests.test_restore_lock import _logged_lines
	store, writes = root_meta_store(monkeypatch)
	seed_monitor(job, {'a.txt': 'a'})
	run_backup(job)
	mode = a_mode_other_than(job.monitor)
	os.chmod(job.monitor, mode)
	write(job, 'a.txt', 'a1')
	lines = _logged_lines(monkeypatch)
	assert len(run_backup(job, OrderedDict([event_entry(job, 'a.txt', 'modify')]))) == 2
	newest = versions(job)[-1]
	assert rv.load_root_meta(newest.path).mode == mode
	assert change_rows(newest) == [('modify', job.monitor + '/a.txt'), ('attrib', job.monitor + '/')] and lines.count(ROOT_CHANGED) == 1
	assert len(run_backup(job, touched=rv.TouchedScopes([], [], root=True))) == 2 and lines.count(ROOT_CHANGED) == 1


def test_the_version_whose_record_write_works_again_names_the_root(job, monkeypatch, poll_fast):
	# the record's write fails (EIO) for a batch of the root's own event alone, after a chmod of the root: from spec 8 (0.55.9) the attempt
	# fails, with no version and the tree it handed over left (0.55.8 made a version that kept the old record and named nothing, and the
	# next batch of a file's write was the one that named the root). The next attempt, the write working, rolls that tree forward into the
	# version that records the chmod and names the root, with the line and the record's 'again' line; a batch of a file's write then holds
	# the modify row alone
	from tests.test_restore_lock import _logged_lines
	store, writes = root_meta_store(monkeypatch)
	seed_monitor(job, {'a.txt': 'a'})
	run_backup(job)
	mode = a_mode_other_than(job.monitor)
	os.chmod(job.monitor, mode)
	lines = _logged_lines(monkeypatch)
	with monkeypatch.context() as patched:
		calls = failing_record_writes(patched)
		with pytest.raises(rv.JobFailure) as failed:
			run_backup(job, touched=rv.TouchedScopes([], [], root=True))
	[orphan] = orphan_trees(job)
	assert failed.value.reason == root_record_reason(job, orphan) and len(calls) == 1
	assert len(versions(job)) == 1 and ROOT_CHANGED not in lines
	assert len(run_backup(job)) == 2 and any(line.startswith('Rolling forward ') for line in lines)
	newest = versions(job)[-1]
	assert newest.path == orphan and rv.load_root_meta(newest.path).mode == mode
	assert change_rows(newest) == [('attrib', job.monitor + '/')] and lines.count(ROOT_CHANGED) == 1
	assert lines.count(f'The metadata of {job.monitor} is kept on {orphan} again') == 1
	write(job, 'a.txt', 'a1')
	assert len(run_backup(job, OrderedDict([event_entry(job, 'a.txt', 'modify')]))) == 3
	assert change_rows(versions(job)[-1]) == [('modify', job.monitor + '/a.txt')] and lines.count(ROOT_CHANGED) == 1
	assert len(run_backup(job, touched=rv.TouchedScopes([], [], root=True))) == 3


@pytest.mark.parametrize('change', ['chmod', 'touch'])
def test_a_roll_forward_names_the_root_that_changed_after_the_cut(job, monkeypatch, poll_fast, change):
	# fails on 63dacbf: the roll-forward, the start's full comparison of a cut batch's tree, never asked the root, so its version held the
	# chmod (or touch) made while the daemon was down in its record and named it nowhere. Now its reading of the root, taken at its look,
	# is compared with the newest committed version's record (the version before the tree: its record is the one the hand-over copied),
	# and the version names the root with one line. Its mtime is compared, as the roll-forward compares every other folder's
	from tests.test_restore_lock import _logged_lines
	store, writes = root_meta_store(monkeypatch)
	seed_monitor(job, {'a.txt': 'a'})
	run_backup(job)
	write(job, 'a.txt', 'a1')
	def cut(*args, **kwargs):
		raise rv.JobFailure('cut for the test, after the hand-over and before the root is recorded')
	with monkeypatch.context() as patched:
		patched.setattr(rv, 'keep_inner_mounts_file', cut)
		with pytest.raises(rv.JobFailure):
			run_backup(job, OrderedDict([event_entry(job, 'a.txt', 'modify')]))
	mode = a_mode_other_than(job.monitor)
	if change == 'chmod':
		os.chmod(job.monitor, mode)
	else:
		os.utime(job.monitor, ns=(10 ** 18, 10 ** 18))
	lines = _logged_lines(monkeypatch)
	assert len(run_backup(job)) == 2
	assert any(line.startswith('Rolling forward ') for line in lines)
	newest = versions(job)[-1]
	record = rv.load_root_meta(newest.path)
	assert record.mode == mode if change == 'chmod' else record.mtime_ns == 10 ** 18
	assert lines.count(ROOT_CHANGED) == 1
	assert change_rows(newest) == [('modify', job.monitor + '/a.txt'), ('attrib', job.monitor + '/')]
	assert open(os.path.join(newest.path, 'a.txt')).read() == 'a1'
	assert len(run_backup(job)) == 2 and lines.count(ROOT_CHANGED) == 1


@pytest.mark.parametrize('stop', ['the locks are not taken', 'the look under the locks fails'])
def test_an_attempt_that_ends_with_no_version_logs_no_line_of_a_changed_root(job, monkeypatch, poll_fast, stop):
	# fails on 63dacbf: the check before the locks logged "making a version of it" itself, so a stop while the locks were waited for, or a
	# disk lost at the look under them (JobFailure), left a line for a version never made. Now the line comes with the version, after its
	# commit: none from the attempt that stops, one from the next that makes it
	from tests.test_restore_lock import _logged_lines
	store, writes = root_meta_store(monkeypatch)
	seed_monitor(job, {'a.txt': 'a'})
	run_backup(job)
	os.chmod(job.monitor, a_mode_other_than(job.monitor))
	lines = _logged_lines(monkeypatch)
	options = dict(only_sync_attributes=True, keep_n_versions=0, backup_size_limit='0')
	real_drop, real_take, takes = rv.drop_unmounted_entries, rv.BackupLocks.take, []
	def take(self, running=None):
		# the first wait is the vault scan's, which a stop there ends before any check; the second is the batch's
		takes.append(1)
		return real_take(self, running) if len(takes) == 1 else False
	def drop(entries, job_name, monitor_path, root_mount, remembered, table, skip, paused, walk, *args, **kwargs):
		if walk == 'wait for the locks':
			raise rv.JobFailure('a disk went while the locks were waited for')
		return real_drop(entries, job_name, monitor_path, root_mount, remembered, table, skip, paused, walk, *args, **kwargs)
	with monkeypatch.context() as patched:
		if stop == 'the locks are not taken':
			patched.setattr(rv.BackupLocks, 'take', take)
			_, manifest, committed = rv.do_backup(OrderedDict(), job_name=job.job_name, monitor_path=job.monitor, vault_path=job.vault, **options)
			manifest.close()
			assert committed is False and len(takes) == 2
		else:
			patched.setattr(rv, 'drop_unmounted_entries', drop)
			with pytest.raises(rv.JobFailure):
				rv.do_backup(OrderedDict(), job_name=job.job_name, monitor_path=job.monitor, vault_path=job.vault, **options)
	assert len(versions(job)) == 1 and ROOT_CHANGED not in lines
	assert len(run_backup(job)) == 2
	assert lines.count(ROOT_CHANGED) == 1 and change_rows(versions(job)[-1]) == [('attrib', job.monitor + '/')]


def test_a_commit_that_fails_once_its_list_has_its_name_is_placed_with_no_line_of_a_changed_root(job, monkeypatch, poll_fast):
	# FAILS: 0.56.1 rolls V1 forward ('Rolling forward ' logged, ROOT_CHANGED once): its database names V0, the newest listed version, so its
	# gate is shut. Turned round from test_a_commit_that_fails_logs_no_line_of_a_changed_root (fails on c169d14: the line came with the record's
	# write, before the commit) by round 0.56.2's spec 1, test 2 (Q113 (a), "Finish, never undo"): a chmod of the root and a file's write in
	# one batch, and the manifest's commit of the version fails (JobFailure, a stand-in for a cut at the commit point): the attempt makes no
	# version, so it logs no line, and its change list is whole at its name in its private folder. The next run_backup()'s scan places V1 as
	# the batch made it (a 'Placing the change list of V1--' line), with no 'Rolling forward ' line, and ROOT_CHANGED is never logged (a
	# placement writes none of the batch's own lines); V1's rows are the batch's, the root's attrib among them; a further run_backup() makes
	# no version
	from tests.test_restore_lock import _logged_lines
	store, writes = root_meta_store(monkeypatch)
	seed_monitor(job, {'a.txt': 'a'})
	run_backup(job)
	os.chmod(job.monitor, a_mode_other_than(job.monitor))
	write(job, 'a.txt', 'a1')
	lines = _logged_lines(monkeypatch)
	# the placement's line is a WARNING (spec section 1, test 2), which _logged_lines() does not keep: its flag is recorded here
	placed_as, logged = [], rv.backuperTeeLogToTl
	def flagged(path, message, **kwargs):
		if str(message).startswith('Placing the change list of V1--'):
			placed_as.append(kwargs.get('warning'))
		return logged(path, message, **kwargs)
	monkeypatch.setattr(rv, 'backuperTeeLogToTl', flagged)
	real_commit, hits = rv.VaultManifest.commit, []
	def commit(self, *args, **kwargs):
		# the version's commit point, the one do_backup() calls itself: every other commit (the vault scan's, a comparison's) works
		if sys._getframe(1).f_code.co_name != 'do_backup':
			return real_commit(self, *args, **kwargs)
		hits.append(1)
		raise rv.JobFailure('cut for the test, at the commit point')
	with monkeypatch.context() as patched:
		patched.setattr(rv.VaultManifest, 'commit', commit)
		with pytest.raises(rv.JobFailure):
			run_backup(job, OrderedDict([event_entry(job, 'a.txt', 'modify')]))
	assert len(hits) == 1
	assert len(versions(job)) == 1 and ROOT_CHANGED not in lines
	assert len(run_backup(job)) == 2
	assert not any(line.startswith('Rolling forward ') for line in lines), lines
	assert [line for line in lines if line.startswith('Placing the change list of V1--')], lines
	assert placed_as == [True], placed_as
	assert ROOT_CHANGED not in lines
	assert change_rows(versions(job)[-1]) == [('modify', job.monitor + '/a.txt'), ('attrib', job.monitor + '/')]
	assert len(run_backup(job)) == 2 and ROOT_CHANGED not in lines


def failing_root_reads(monkeypatch, job, failing):
	'''
	rv.root_meta_now() stood in for: the calls failing(caller, n) says fail raise EIO (a flaky disk, a FUSE or network root), caller being
	the name of the function that calls it and n the count of that caller's calls so far, this one included; every other call reads the
	root. Returns the callers in order.
	'''
	real, callers = rv.root_meta_now, []
	def root_meta_now(*args, **kwargs):
		caller = sys._getframe(1).f_code.co_name
		callers.append(caller)
		if failing(caller, callers.count(caller)):
			raise OSError(errno.EIO, os.strerror(errno.EIO), job.monitor)
		return real(*args, **kwargs)
	monkeypatch.setattr(rv, 'root_meta_now', root_meta_now)
	return callers


def test_a_look_that_cannot_read_the_root_leaves_the_batchs_one_reading_to_the_commit_which_judges_it(job, monkeypatch, poll_fast):
	# fails on 9817523 (R28: the commit's record_root_meta() read the root again and wrote a reading no comparison judged, so the record held
	# the chmod and no row or line named it): a chmod of the root and a file's write in one batch, and the look's reading of the root fails
	# once (do_backup()'s first read). The commit takes the batch's one reading instead and judges it by the same rule: the version's record
	# holds the chmod, its list ends with the root's row, and the line comes once, after the commit; the batch the chmod's own event brings
	# then makes none
	from tests.test_restore_lock import _logged_lines
	store, writes = root_meta_store(monkeypatch)
	seed_monitor(job, {'a.txt': 'a'})
	run_backup(job)
	mode = a_mode_other_than(job.monitor)
	os.chmod(job.monitor, mode)
	write(job, 'a.txt', 'a1')
	lines = _logged_lines(monkeypatch)
	real_commit = rv.VaultManifest.commit
	def commit(self, *args, **kwargs):
		result = real_commit(self, *args, **kwargs)
		if sys._getframe(1).f_code.co_name == 'do_backup':
			lines.append('(the version committed)')
		return result
	with monkeypatch.context() as patched:
		callers = failing_root_reads(patched, job, lambda caller, n: caller == 'do_backup' and n == 1)
		patched.setattr(rv.VaultManifest, 'commit', commit)
		assert len(run_backup(job, OrderedDict([event_entry(job, 'a.txt', 'modify')]))) == 2
	newest = versions(job)[-1]
	assert rv.load_root_meta(newest.path).mode == mode
	assert change_rows(newest) == [('modify', job.monitor + '/a.txt'), ('attrib', job.monitor + '/')]
	assert lines.count(ROOT_CHANGED) == 1 and lines.index('(the version committed)') < lines.index(ROOT_CHANGED)
	assert callers == ['do_backup', 'do_backup'] and not any('Cannot keep the metadata' in line for line in lines)
	assert len(run_backup(job, touched=rv.TouchedScopes([], [], root=True))) == 2 and lines.count(ROOT_CHANGED) == 1


def test_a_root_that_cannot_be_read_at_all_keeps_the_old_record_names_nothing_and_says_the_error_once(job, monkeypatch, poll_fast):
	# pin: every read of the root fails (EIO), at the look, at the commit and in record_root_meta(), over two batches of a file's write after
	# a chmod of the root: each makes its version for the file, which keeps the record the version before had (the hand-over's copy), names
	# nothing of the root and logs no line of a change, and the error is said once while it lasts (passes on 9817523 too)
	from tests.test_restore_lock import _logged_lines
	store, writes = root_meta_store(monkeypatch)
	seed_monitor(job, {'a.txt': 'a'})
	run_backup(job)
	before = rv.load_root_meta(versions(job)[0].path)
	os.chmod(job.monitor, a_mode_other_than(job.monitor))
	lines = _logged_lines(monkeypatch)
	with monkeypatch.context() as patched:
		callers = failing_root_reads(patched, job, lambda caller, n: True)
		for content, count in (('a1', 2), ('a2', 3)):
			write(job, 'a.txt', content)
			assert len(run_backup(job, OrderedDict([event_entry(job, 'a.txt', 'modify')]))) == count
			newest = versions(job)[-1]
			assert rv.load_root_meta(newest.path) == before
			assert change_rows(newest) == [('modify', job.monitor + '/a.txt')]
	assert 'record_root_meta' in callers and set(callers) <= {'do_backup', 'record_root_meta'}
	assert ROOT_CHANGED not in lines and len([line for line in lines if 'Cannot keep the metadata' in line]) == 1


# ---- the final fix wave, FW3: a record or a root that cannot be read under the locks fails the attempt; an undecodable record is a difference


def failing_record_reads(monkeypatch, version_path, error, once=False):
	'''
	os.getxattr() of ROOT_META_XATTR at version_path (by its real path) raises error from now on: every read of it (a disk that keeps
	failing), or with once the first that load_root_meta() makes (a flaky one: the oracle's reads, and the hand-over's copy, go on as they
	did); every other read goes on as it did.
	'''
	real_get, failed = os.getxattr, []
	def getxattr(path, name, *args, **kwargs):
		if name == rv.ROOT_META_XATTR and os.path.realpath(path) == os.path.realpath(version_path):
			if not once or (not failed and sys._getframe(1).f_code.co_name == 'load_root_meta'):
				failed.append(path)
				raise OSError(error, os.strerror(error), path)
		return real_get(path, name, *args, **kwargs)
	monkeypatch.setattr(os, 'getxattr', getxattr)


def test_a_record_that_cannot_be_read_fails_the_check_under_the_locks(job, monkeypatch):
	# fails on 8746d84 (DID NOT RAISE: root_meta_changed() took any error reading the newest version's record for "no difference", and the
	# commit then wrote the batch's reading over it, so a change between the two records was in no version's list): given the batch's
	# reading (under the locks), an error reading the record other than "no record" (ENODATA, ENOTSUP, which is EOPNOTSUPP) is a JobFailure
	# naming the version folder and the error. The question before the locks (no reading given) answers a difference for it, so the batch
	# takes the locks, where that read fails the attempt (fails on c02712e at EIO, whose question before the locks
	# answered no difference, so a batch with nothing else committed no differences: the residual pass's RP2)
	store, writes = root_meta_store(monkeypatch)
	version = a_version_folder(job)
	assert rv.record_root_meta(job.monitor, version)
	reading = rv.root_meta_now(job.monitor)._replace(mode=a_mode_other_than(job.monitor))
	assert rv.root_meta_changed(job.monitor, version, job.root, reading)
	for error in (errno.ENODATA, errno.ENOTSUP, errno.EIO):
		with monkeypatch.context() as failing:
			failing_record_reads(failing, version, error)
			assert rv.root_meta_changed(job.monitor, version, job.root) is (error == errno.EIO)
			if error != errno.EIO:
				assert not rv.root_meta_changed(job.monitor, version, job.root, reading)
				continue
			with pytest.raises(rv.JobFailure) as failed:
				rv.root_meta_changed(job.monitor, version, job.root, reading)
	assert failed.value.reason == f"cannot read the record of {job.monitor}'s own metadata on {version} ({rv.ROOT_META_XATTR}): Input/output error; the next attempt goes on with it"


def test_a_batch_whose_newest_record_cannot_be_read_fails_and_the_next_names_the_root(job, monkeypatch, poll_fast):
	# fails on 8746d84 (DID NOT RAISE: the version of the file's write was made with no row for the root, and its record took the new mode,
	# so no later version named the chmod): a chmod of the root and a file's write in one batch, and the newest version's record cannot be
	# read (EIO, once, by the look's check under the locks: a flaky disk; one that keeps failing failed 8746d84's hand-over too, with a
	# traceback, at its copy of the record): the attempt fails, naming the version folder, with no version and no line of a change; once it
	# reads, the next batch makes the version, naming the file's write and the root
	from tests.test_restore_lock import _logged_lines
	store, writes = root_meta_store(monkeypatch)
	seed_monitor(job, {'a.txt': 'a'})
	run_backup(job)
	v0 = versions(job)[0].path
	mode = a_mode_other_than(job.monitor)
	os.chmod(job.monitor, mode)
	write(job, 'a.txt', 'a1')
	lines = _logged_lines(monkeypatch)
	with monkeypatch.context() as failing:
		failing_record_reads(failing, v0, errno.EIO, once=True)
		with pytest.raises(rv.JobFailure) as failed:
			run_backup(job, OrderedDict([event_entry(job, 'a.txt', 'modify')]))
	assert failed.value.reason.startswith(f"cannot read the record of {job.monitor}'s own metadata on {v0} ") and 'Input/output error' in failed.value.reason
	assert len(versions(job)) == 1 and ROOT_CHANGED not in lines
	assert len(run_backup(job, OrderedDict([event_entry(job, 'a.txt', 'modify')]))) == 2
	newest = versions(job)[-1]
	assert rv.load_root_meta(newest.path).mode == mode and lines.count(ROOT_CHANGED) == 1
	assert change_rows(newest) == [('modify', job.monitor + '/a.txt'), ('attrib', job.monitor + '/')]


def test_an_undecodable_record_makes_a_version_that_names_the_root_and_replaces_it(job, monkeypatch, poll_fast):
	# fails on 8746d84 (no version: an undecodable record read as no difference, before the locks and under them): the newest version's
	# record cannot be decoded, and a batch holds the root's own event alone: a difference, so the batch makes a version that names the root,
	# with its line, and whose record, the batch's reading, replaces the bad one; the next such batch makes none
	from tests.test_restore_lock import _logged_lines
	store, writes = root_meta_store(monkeypatch)
	seed_monitor(job, {'a.txt': 'a'})
	run_backup(job)
	store[os.path.realpath(versions(job)[0].path)] = b'{"v": 1,'
	lines = _logged_lines(monkeypatch)
	assert len(run_backup(job, touched=rv.TouchedScopes([], [], root=True))) == 2
	newest = versions(job)[-1]
	assert rv.load_root_meta(newest.path)[:6] == root_now(job.monitor)[:6] and change_rows(newest) == [('attrib', job.monitor + '/')]
	assert lines.count(ROOT_CHANGED) == 1
	assert len(run_backup(job, touched=rv.TouchedScopes([], [], root=True))) == 2 and lines.count(ROOT_CHANGED) == 1


def test_a_batch_of_the_roots_event_alone_whose_look_cannot_read_the_root_fails_the_attempt(job, monkeypatch, poll_fast):
	# fails on 8746d84 (DID NOT RAISE: it committed no differences, and the chmod waited for the next batch that reads the root, which a quiet
	# tree may not bring for long): a chmod of the root and a batch of the root's own event alone. The check before the locks reads the root
	# and finds it changed; the look's one reading under the locks fails (EIO): the attempt fails, with no version and no line of a change.
	# The next batch reads it and makes the version, naming the root
	from tests.test_restore_lock import _logged_lines
	store, writes = root_meta_store(monkeypatch)
	seed_monitor(job, {'a.txt': 'a'})
	run_backup(job)
	os.chmod(job.monitor, a_mode_other_than(job.monitor))
	lines = _logged_lines(monkeypatch)
	with monkeypatch.context() as patched:
		callers = failing_root_reads(patched, job, lambda caller, n: caller == 'do_backup')
		with pytest.raises(rv.JobFailure) as failed:
			run_backup(job, touched=rv.TouchedScopes([], [], root=True))
	assert failed.value.reason == f"cannot read {job.monitor}'s own metadata: Input/output error; the next attempt reads it again"
	assert callers == ['root_meta_changed', 'do_backup'] and len(versions(job)) == 1 and ROOT_CHANGED not in lines
	assert len(run_backup(job, touched=rv.TouchedScopes([], [], root=True))) == 2 and lines.count(ROOT_CHANGED) == 1
	assert change_rows(versions(job)[-1]) == [('attrib', job.monitor + '/')]


@pytest.mark.parametrize('batch', ['the roots event', 'a full comparison'])
@pytest.mark.parametrize('unreadable', ['the root', 'its record'])
def test_a_batch_with_only_the_root_to_judge_that_cannot_read_the_root_or_its_record_fails_the_attempt(job, monkeypatch, poll_fast, unreadable, batch):
	# fails on c02712e (DID NOT RAISE: the check before the locks answered no difference for a root or a record it could not read, so the
	# batch committed no differences, and the chmod waited, named by no version, for a later batch that reads both): a chmod of the root,
	# then a batch with nothing else to back up (the root's own event alone, or a full comparison) whose every read of the root, or of the
	# newest version's record, fails (EIO). The check before the locks takes a read that fails for a difference, so the batch takes the
	# locks, where the same read fails the attempt with the final fix wave's text (FW3): no version and no line of a change. Once both
	# read, the next such batch makes the version that names the root (the residual pass, RP2)
	from tests.test_restore_lock import _logged_lines
	store, writes = root_meta_store(monkeypatch)
	seed_monitor(job, {'a.txt': 'a'})
	run_backup(job)
	v0 = versions(job)[0].path
	os.chmod(job.monitor, a_mode_other_than(job.monitor))
	lines = _logged_lines(monkeypatch)
	options = {} if batch == 'a full comparison' else {'touched': rv.TouchedScopes([], [], root=True)}
	with monkeypatch.context() as failing:
		if unreadable == 'the root':
			failing_root_reads(failing, job, lambda caller, n: True)
		else:
			failing_record_reads(failing, v0, errno.EIO)
		with pytest.raises(rv.JobFailure) as failed:
			run_backup(job, **options)
	if unreadable == 'the root':
		assert failed.value.reason == f"cannot read {job.monitor}'s own metadata: Input/output error; the next attempt reads it again"
	else:
		assert failed.value.reason == f"cannot read the record of {job.monitor}'s own metadata on {v0} ({rv.ROOT_META_XATTR}): Input/output error; the next attempt goes on with it"
	assert len(versions(job)) == 1 and ROOT_CHANGED not in lines
	assert len(run_backup(job, **options)) == 2 and lines.count(ROOT_CHANGED) == 1
	assert change_rows(versions(job)[-1]) == [('attrib', job.monitor + '/')]


def test_a_batch_that_creates_a_file_in_the_root_makes_a_version_with_no_row_for_the_root(job, monkeypatch, poll_fast):
	# pin: a create moves the root's mtime and raises only a named event, so the batch has no root event and its commit leaves the mtime out of
	# what it compares: the version records the new mtime and names no root row and no line. A build that compares the mtime at every commit
	# gives each such version a root row
	from tests.test_restore_lock import _logged_lines
	store, writes = root_meta_store(monkeypatch)
	seed_monitor(job, {'a.txt': 'a'})
	os.utime(job.monitor, ns=(10 ** 18, 10 ** 18))
	run_backup(job)
	assert rv.load_root_meta(versions(job)[0].path).mtime_ns == 10 ** 18
	write(job, 'new.txt', 'n')
	assert os.lstat(job.monitor).st_mtime_ns != 10 ** 18
	lines = _logged_lines(monkeypatch)
	assert len(run_backup(job, OrderedDict([event_entry(job, 'new.txt', 'create')]))) == 2
	newest = versions(job)[-1]
	assert rv.load_root_meta(newest.path).mtime_ns == os.lstat(job.monitor).st_mtime_ns
	assert change_rows(newest) == [('create', job.monitor + '/new.txt')] and ROOT_CHANGED not in lines


# ---- round 0.55.9, spec 8: a fresh batch of the root's change alone whose record cannot be written fails its attempt, once --------------


def test_a_root_record_failing_once_fails_the_attempt_and_the_retry_names_the_root(job, monkeypatch, poll_fast):
	# FAILS: 0.55.8 commits an empty V2 (DID NOT RAISE). V0, V1, Keep N 2, a chmod of the root, and the record's write at the commit failing
	# once (EIO): the first attempt fails with the new reason, V1 the newest, V0 pruned, the tree it handed over left, one 'Cannot keep'
	# line. The next attempt rolls that tree forward: V2's record holds the new mode, its list names the root, the record's 'again' line
	# with it; V1 and V2 kept
	from tests.test_restore_lock import _logged_lines
	store, writes = root_meta_store(monkeypatch)
	mode = two_versions_and_a_chmod(job)
	calls = failing_record_writes(monkeypatch, times=1)
	lines = _logged_lines(monkeypatch)
	with pytest.raises(rv.JobFailure) as failed:
		run_backup(job, keep_n_versions=2)
	[orphan] = orphan_trees(job)
	assert failed.value.reason == root_record_reason(job, orphan) and not failed.value.permanent
	assert [version.number for version in versions(job)] == [1] and os.path.basename(orphan).startswith('V2--')
	assert open(os.path.join(orphan, 'sub', 'f.txt')).read() == 'xx'
	assert len(calls) == 1 and sum('Cannot keep the metadata' in line for line in lines) == 1 and ROOT_CHANGED not in lines
	assert len(run_backup(job, keep_n_versions=2)) == 2 and any(line.startswith('Rolling forward ') for line in lines)
	kept = versions(job)
	assert [version.number for version in kept] == [1, 2] and kept[1].path == orphan and not orphan_trees(job)
	assert rv.load_root_meta(kept[1].path).mode == mode and change_rows(kept[1]) == [('attrib', job.monitor + '/')]
	assert lines.count(ROOT_CHANGED) == 1 and lines.count(f'The metadata of {job.monitor} is kept on {orphan} again') == 1
	assert len(calls) == 2 and sum('Cannot keep the metadata' in line for line in lines) == 1


def test_an_empty_monitored_folders_root_record_failing_once_makes_no_empty_version(job, monkeypatch, poll_fast):
	# FAILS: 0.55.8 commits an empty V2 at the first attempt (DID NOT RAISE). A monitored folder that holds nothing: V0, V1 (a chmod of the
	# root), Keep N 2, another chmod, and the record's write failing once. The first attempt fails, V0 pruned; its tree is empty, a skeleton
	# to the next attempt's scan, which removes it, and the 'failed' mark holds that root-only batch before the locks: no version, no
	# failure. The mark cleared (a restart) and the write working, the start's version names the root
	store, writes = root_meta_store(monkeypatch)
	run_backup(job)
	os.chmod(job.monitor, a_mode_other_than(job.monitor))
	assert len(run_backup(job)) == 2
	mode = a_mode_other_than(job.monitor)
	os.chmod(job.monitor, mode)
	calls = failing_record_writes(monkeypatch, times=1)
	with pytest.raises(rv.JobFailure) as failed:
		run_backup(job, keep_n_versions=2)
	[orphan] = orphan_trees(job)
	assert failed.value.reason == root_record_reason(job, orphan) and os.listdir(orphan) == []
	assert [version.number for version in versions(job)] == [1]
	assert len(run_backup(job, keep_n_versions=2)) == 1 and not orphan_trees(job) and len(calls) == 1
	rv.ROOT_META_TROUBLE.clear()
	assert len(the_start(job)) == 2
	newest = versions(job)[-1]
	assert rv.load_root_meta(newest.path).mode == mode and change_rows(newest) == [('attrib', job.monitor + '/')] and len(calls) == 2


def test_a_root_put_back_before_the_retry_commits_an_empty_list(job, monkeypatch, poll_fast):
	# FAILS: 0.55.8 commits an empty V2 at the first attempt (DID NOT RAISE). Q54's way, pinned from the retry on: V0, V1, Keep N 2, a chmod
	# of the root, the record's write failing once; the root put back to the mode V1's record holds before the retry, whose roll-forward
	# reads it as that record holds it, and commits V2 with an empty list and no line of a change
	from tests.test_restore_lock import _logged_lines
	store, writes = root_meta_store(monkeypatch)
	two_versions_and_a_chmod(job)
	was = rv.load_root_meta(versions(job)[-1].path).mode
	calls = failing_record_writes(monkeypatch, times=1)
	with pytest.raises(rv.JobFailure):
		run_backup(job, keep_n_versions=2)
	[orphan] = orphan_trees(job)
	assert len(calls) == 1
	os.chmod(job.monitor, was)
	lines = _logged_lines(monkeypatch)
	assert len(run_backup(job, keep_n_versions=2)) == 2 and any(line.startswith('Rolling forward ') for line in lines)
	kept = versions(job)
	assert [version.number for version in kept] == [1, 2] and kept[1].path == orphan
	assert rv.load_root_meta(kept[1].path).mode == was and change_rows(kept[1]) == [] and ROOT_CHANGED not in lines


@pytest.mark.parametrize('mark', ['clear', 'failed_write', 'failed_read', 'verified'])
def test_a_batch_whose_entry_leaves_no_row_beside_a_root_change(job, monkeypatch, poll_fast, mark):
	# FAILS for 'clear': 0.55.8 commits an empty V2 (DID NOT RAISE); pin for 'failed_write' and 'failed_read', an empty version as on 0.55.8
	# (C-o). V0, V1, Keep N 2, a chmod of the root, then a batch of a.txt's create whose replay finds it gone (a stand-in monitored_stat()
	# removes it at its first look at it, then answers as the real one), so it applies no row, and whose record write fails. With the job's
	# record trouble clear, the attempt fails and the roll-forward commits as in the test of one failure. With the mark already 'failed',
	# the batch commits an empty version with no failed attempt, whether an earlier batch with another change (b.txt's write) set it by a
	# write that failed, or by reads of the root that failed (its look's, its commit's and record_root_meta()'s own, given no reading,
	# a stand-in root_meta_now() answering EIO) before the reads work again. 'verified' is a pin: the stand-in answers its first look "not there"
	# and leaves a.txt, which the batch also names as touched, so its verification copies it: the version commits that one fix with no failed attempt
	from tests.test_restore_lock import _logged_lines
	store, writes = root_meta_store(monkeypatch)
	seed_monitor(job, {'sub/f.txt': 'a', 'b.txt': 'b'})
	run_backup(job)
	one_file_batch(job, 0)
	mode = a_mode_other_than(job.monitor)
	os.chmod(job.monitor, mode)
	calls = failing_record_writes(monkeypatch, times=1 if mark == 'clear' else None)
	lines = _logged_lines(monkeypatch)
	if mark.startswith('failed'):
		write(job, 'b.txt', 'b1')
		with monkeypatch.context() as patched:
			callers = failing_root_reads(patched, job, lambda caller, n: True) if mark == 'failed_read' else []
			assert len(run_backup(job, OrderedDict([event_entry(job, 'b.txt', 'modify')]), keep_n_versions=2)) == 2
		assert change_rows(versions(job)[-1]) == [('modify', job.monitor + '/b.txt')] and rv.load_root_meta(versions(job)[-1].path).mode != mode
		if mark == 'failed_read':
			assert 'record_root_meta' in callers and set(callers) <= {'do_backup', 'record_root_meta'} and calls == []
		else:
			assert len(calls) == 1
		assert rv.ROOT_META_TROUBLE[(job.monitor, job.job_vault)] == 'failed'
	gone, looks = os.path.join(job.monitor, 'a.txt'), []
	real_look = rv.monitored_stat
	def monitored_stat(path):
		if os.path.realpath(path) == os.path.realpath(gone) and not looks:
			looks.append(path)
			if mark == 'verified':
				return False
			os.remove(gone)
		return real_look(path)
	monkeypatch.setattr(rv, 'monitored_stat', monitored_stat)
	write(job, 'a.txt', 'new')
	before = len(calls)
	batch = OrderedDict([event_entry(job, 'a.txt', 'create')])
	if mark == 'clear':
		with pytest.raises(rv.JobFailure) as failed:
			run_backup(job, batch, keep_n_versions=2)
		[orphan] = orphan_trees(job)
		assert failed.value.reason == root_record_reason(job, orphan) and [version.number for version in versions(job)] == [1]
		assert len(looks) == 1 and len(calls) == before + 1
		assert len(run_backup(job, keep_n_versions=2)) == 2 and any(line.startswith('Rolling forward ') for line in lines)
		kept = versions(job)
		assert [version.number for version in kept] == [1, 2] and kept[1].path == orphan
		assert rv.load_root_meta(kept[1].path).mode == mode and change_rows(kept[1]) == [('attrib', job.monitor + '/')]
		assert lines.count(ROOT_CHANGED) == 1 and lines.count(f'The metadata of {job.monitor} is kept on {orphan} again') == 1
	else:
		touched = rv.TouchedScopes([], ['a.txt']) if mark == 'verified' else None
		assert len(run_backup(job, batch, keep_n_versions=2, touched=touched)) == 2
		kept = versions(job)
		assert [version.number for version in kept] == ([1, 2] if mark == 'verified' else [2, 3]) and not orphan_trees(job)
		assert change_rows(kept[1]) == ([('create', gone)] if mark == 'verified' else []) and rv.load_root_meta(kept[1].path).mode != mode
		assert len(looks) == 1 and len(calls) == before + 1 and ROOT_CHANGED not in lines
	assert os.path.lexists(gone) == (mark == 'verified') and any(line.startswith('Not tracking a.txt') for line in lines)
	assert sum('Cannot keep the metadata' in line for line in lines) == 1


def test_a_record_that_fails_at_the_hand_over_makes_no_version(job, monkeypatch, poll_fast):
	# pin: p1b, as on 0.55.8. V0, V1, Keep N 2, a chmod of the root, and every write of the root's record failing (EIO): the hand-over's
	# copy of the version before's record onto the new folder of links raises before the exchange, so the attempt makes no version, the
	# Keep N prune having removed V0, and the folder of links is left for the scan; with the writes working, the next attempt removes it and
	# makes the version that names the root
	store, writes = root_meta_store(monkeypatch)
	mode = two_versions_and_a_chmod(job)
	stored, callers = os.setxattr, []
	def failing(path, name, *args, **kwargs):
		if name == rv.ROOT_META_XATTR:
			callers.append(sys._getframe(1).f_code.co_name)
			raise OSError(errno.EIO, os.strerror(errno.EIO), path)
		return stored(path, name, *args, **kwargs)
	with monkeypatch.context() as patched:
		patched.setattr(os, 'setxattr', failing)
		with pytest.raises(OSError) as failed:
			run_backup(job, keep_n_versions=2)
	assert failed.value.errno == errno.EIO and callers == ['hand_over']
	assert [version.number for version in versions(job)] == [1]
	[orphan] = orphan_trees(job)
	assert rv.is_skeleton(orphan) and os.path.isfile(os.path.join(versions(job)[0].path, 'sub', 'f.txt'))
	assert len(run_backup(job, keep_n_versions=2)) == 2
	kept = versions(job)
	assert [version.number for version in kept] == [1, 2] and not orphan_trees(job)
	assert rv.load_root_meta(kept[1].path).mode == mode and change_rows(kept[1]) == [('attrib', job.monitor + '/')]


@pytest.mark.parametrize('inside', [('disk',), ('sub/disk',), ('sub', 'sub/disk')], ids=['disk', 'sub_disk', 'one_in_another'])
def test_a_folder_with_something_mounted_inside_it_is_refused_before_it_is_moved(inside, job, tmp_path, capsys, fake_pool):
	# FAILS on a draft of round 0.56.4, as on 0.56.3: the move aside takes the mount along, the disk then mounted under the folder moved aside, where removing that folder empties
	# it, and the restore says done. Now the last mount is named, which can be unmounted, and nothing is moved; with each unmounted, the restore goes on
	seed_monitor(job, {'proj/a.txt': 'a-v0', f'proj/{inside[-1]}/': None})
	run_backup(job)
	write_rule(job)
	write(job, 'proj/a.txt', 'a-now')
	target = os.path.realpath(f'{job.monitor}/proj')
	points = [fake_pool.add_mount(os.path.join(target, point)) for point in inside]
	for point in reversed(points):
		code, stdout, err = restore(tmp_path, capsys, target, '--in-place', '--version', '0')
		assert (code, stdout) == (rv.EXIT_COMMAND_FAILED, ''), err
		assert err == (f'Not restoring in place: {point} is mounted inside {target}, and would be moved aside with it. Nothing was moved: restore into a folder instead '
			f'(give a destination in place of --in-place), or, where {rv.FSTAB_PATH} does not name that mount, unmount it and run the restore again\n')
		assert asides(job.monitor, 'proj') == [] and tree(target)['a.txt'] == 'a-now'
		fake_pool.drop(point)
	code, stdout, err = restore(tmp_path, capsys, target, '--in-place', '--version', '0')
	assert (code, err) == (0, ''), stdout
	assert tree(target)['a.txt'] == 'a-v0' and len(asides(job.monitor, 'proj')) == 1


def test_in_place_root_counts_the_newest_versions_files_through_its_forward_links(tmp_path, monkeypatch):
	# FAILS on a draft of round 0.56.4: the newest version's folder was counted by tree_usage(), which takes a forward link for nothing, and a folder a batch handed over, or one
	# cut past that, holds mostly links: a job that does not fit went on with no word
	names = [f'V{n}--2021-01-0{n}_00-00-00_-0800' for n in (1, 2)]
	vault = tmp_path / 'vault'
	for name in names:
		os.makedirs(vault / name / 'd')
	with open(vault / names[1] / 'd' / 'big', 'wb') as f:
		f.write(os.urandom(2 << 20))
	os.symlink(f'../../{names[1]}/d/big', vault / names[0] / 'd' / 'big')
	# the newest kept version, the hand-over's links in its folder, its name counting more than the free space
	kept = [rv.KeptVersion(1, str(vault / names[0]), names[0], 0.0, 4 << 20, 1, '', 0.0)]
	monkeypatch.setattr(os, 'statvfs', lambda path: os.statvfs_result((4096, 1, 1 << 20, 1 << 20, 1 << 20, 100, 50, 50, 0, 255)))
	status = types.SimpleNamespace(alive=False, jobs={})
	with pytest.raises(rv.CommandError) as refused:
		rv.confirm_whole_job_in_place('job', kept[0], kept, str(tmp_path), status, True, False, None, io.StringIO())
	assert f'less than the {rv.show_size(2 << 20)} the newest kept version, V1, takes in the vault' in refused.value.message


@pytest.mark.parametrize('case', ['folders', 'an_unreadable_entry', 'no_folder_at_its_top'])
def test_in_place_root_counts_folders_and_goes_by_the_recorded_size_where_the_walk_cannot_tell(case, tmp_path, monkeypatch):
	# FAILS: [folders] a draft of round 0.56.4 counts files alone, and goes on where the folders of a job, each a block of its own as the recorded sizes count them, take more than is free.
	# [the other two] pins: an entry that cannot be read, or a version whose own folder is not there, tells nothing, so the size in the name decides
	name = 'V1--2021-01-01_00-00-00_-0800'
	top = tmp_path / 'vault' / name
	for folder in ('d/e', 'f'):
		os.makedirs(top / folder)
	(top / 'd' / 'a').write_text('a' * 100)
	taken = rv.tree_usage(str(top))[0]
	assert taken == 3 * rv.FOLDER_BYTES + 100
	if case == 'no_folder_at_its_top':
		shutil.rmtree(top)
	elif case == 'an_unreadable_entry':
		walk = rv.iter_version_entries

		def walking(*args, **kwargs):
			yield from walk(*args, **kwargs)
			yield 'x', rv.Walked('unreadable', str(top / 'x'), None, [], 'Input/output error')
		monkeypatch.setattr(rv, 'iter_version_entries', walking)
	kept = [rv.KeptVersion(1, str(top), name, 0.0, 4 << 20, 1, '', 0.0)]
	monkeypatch.setattr(os, 'statvfs', lambda path: os.statvfs_result((4096, 4096, 1 << 20, 2, 2, 100, 50, 50, 0, 255)))
	status = types.SimpleNamespace(alive=False, jobs={})
	with pytest.raises(rv.CommandError) as refused:
		rv.confirm_whole_job_in_place('job', kept[0], kept, str(tmp_path), status, True, False, None, io.StringIO())
	assert f'less than the {rv.show_size(taken if case == "folders" else 4 << 20)} the newest kept version, V1, takes in the vault' in refused.value.message


@pytest.mark.parametrize('form', ['a_file', 'a_folder', 'the_whole_job', 'accept', 'a_loop'])
def test_in_place_refuses_a_job_whose_folder_became_a_link(form, job, tmp_path, capsys):
	# Restore in place refuses a job whose folder became a link, whatever is restored, and writes nothing. The job's path, as the rule holds it, still finds the job, and a
	# restore into a folder of one's own ends with it restored
	top = os.path.realpath(tmp_path)
	shared, other = f'{top}/shared', f'{top}/other'
	job = job._replace(monitor=f'{shared}/data')
	seed_monitor(job, {'proj/a.txt': 'v0', 'proj/sub/b.txt': 'b'})
	os.chmod(shared, 0o777)
	run_backup(job)
	write_rule(job)
	os.rename(job.monitor, f'{shared}/moved')
	if form in ('the_whole_job', 'a_loop'):
		os.mkdir(other)
	elif form == 'accept':
		os.mkdir(other)
		mark(f'{other}/proj', job, 'proj', versions(job)[0].name)
	else:
		shutil.copytree(f'{shared}/moved', other)
		with open(f'{other}/proj/a.txt', 'w', encoding='utf-8') as f:
			f.write('the other one')
	os.symlink(job.monitor if form == 'a_loop' else other, job.monitor)
	if form == 'a_loop':
		# a loop of one's own, which leads nowhere: a folder only this user can write in
		os.chmod(shared, 0o755)
	before = snapshot(top)
	what = {'a_folder': f'{job.monitor}/proj', 'the_whole_job': job.monitor, 'accept': f'{job.monitor}/proj'}.get(form, f'{job.monitor}/proj/a.txt')
	argv = ('--job', 'job', '--version', '0')
	code, stdout, err = restore(tmp_path, capsys, what, *argv, '--in-place', '--yes', *(('--accept',) if form == 'accept' else ()))
	reason = too_many_links(job.monitor) if form == 'a_loop' else turned_reason(job.monitor)
	assert (code, stdout, err) == (rv.EXIT_USAGE, '', f"Not restoring in place: on the way of job's path, {reason}; restore into a folder of your own instead\n")
	after = {path: entry for path, entry in snapshot(top).items() if not path.startswith(f'{top}/state')}
	assert after == {path: entry for path, entry in before.items() if not path.startswith(f'{top}/state')}
	mine = destination(tmp_path, 'mine')
	code, stdout, err = restore(tmp_path, capsys, what, *argv, mine)
	assert (code, err) == (0, ''), stdout
	restored = tree(mine)
	whole = {'proj/': None, 'proj/a.txt': 'v0', 'proj/sub/': None, 'proj/sub/b.txt': 'b'}
	file = {'a.txt': 'v0'}
	assert restored == {'a_file': file, 'a_loop': file, 'the_whole_job': {'data/': None, **{f'data/{rel}': text for rel, text in whole.items()}}}.get(form, whole)


@pytest.mark.parametrize('when', ['as_the_versions_are_listed', 'as_it_was_judged'])
@pytest.mark.parametrize('form', ['a_destination', 'in_place', 'the_whole_job'])
def test_a_folder_turned_into_a_link_before_the_first_look_is_not_gone_through(form, when, job, tmp_path, capsys, monkeypatch):
	# The restore writes only what it was asked about: where a link on the way has changed, it writes nothing and says to run it again, and that run refuses the link
	top = os.path.realpath(tmp_path)
	shared, other = f'{top}/shared', destination(tmp_path, 'other')
	in_shared = form != 'a_destination'
	if in_shared:
		job = job._replace(monitor=f'{shared}/data')
	seed_monitor(job, {'proj/a.txt': 'v0'})
	os.makedirs(shared, exist_ok=True)
	os.chmod(shared, 0o777)
	run_backup(job)
	write_rule(job)
	turned = job.monitor if in_shared else f'{shared}/out'
	if form == 'in_place':
		os.mkdir(f'{other}/proj')
	elif form == 'the_whole_job':
		shutil.rmtree(f'{job.monitor}/proj')
	else:
		os.mkdir(turned)
	def turn():
		if not os.path.islink(turned):
			os.rename(turned, f'{shared}/moved')
			os.symlink(other, turned)
	listing, finding, walking, found = rv.versions_of_a_batch, rv.find_job, rv.resolve_through_own_links, []

	def turning(*args, **kwargs):
		turn()
		return listing(*args, **kwargs)

	def naming(*args, **kwargs):
		found.append(finding(*args, **kwargs))
		return found[-1]

	def judging(path):
		# the restore's own judging: of the destination before the rules are read, in place of the job's path after its job is found
		answer = walking(path)
		if path == turned and bool(found) == in_shared:
			turn()
		return answer
	if when == 'as_it_was_judged':
		monkeypatch.setattr(rv, 'find_job', naming)
		monkeypatch.setattr(rv, 'resolve_through_own_links', judging)
	else:
		monkeypatch.setattr(rv, 'versions_of_a_batch', turning)
	argv = {'a_destination': (f'{job.monitor}/proj', turned), 'in_place': (f'{job.monitor}/proj/a.txt', '--in-place'),
		'the_whole_job': (job.monitor, '--in-place', '--yes')}[form]
	rel = {'a_destination': '/proj', 'in_place': '/proj/a.txt', 'the_whole_job': ''}[form]
	before = tree(other)
	code, stdout, err = restore(tmp_path, capsys, *argv, '--version', '0')
	assert os.path.islink(turned) and tree(other) == before, (code, stdout, err)
	assert (code, stdout, err) == (rv.EXIT_COMMAND_FAILED, '', f'Not restoring: this restore was asked about {turned}{rel}, and {other}{rel} would be written now, as a link on the way '
		'has changed: run it again\n')
	monkeypatch.undo()
	code, stdout, err = restore(tmp_path, capsys, *argv, '--version', '0')
	assert (code, stdout) == (rv.EXIT_USAGE, '') and turned_reason(turned) in err and tree(other) == before, (code, stdout, err)


@pytest.mark.parametrize('form', ['a_file', 'the_whole_job'])
def test_in_place_goes_by_the_path_it_judged_at_both_looks(form, job, tmp_path, capsys, monkeypatch):
	# pin: a link of one's own that comes on the job's path after the rules were read is followed as the path is judged, and that path is the one both looks at the
	# target go by
	seed_monitor(job, {'a.txt': 'v0'})
	run_backup(job)
	write_rule(job)
	top = os.path.realpath(tmp_path)
	other = destination(tmp_path, 'other')
	finding = rv.find_job

	def linked(*args, **kwargs):
		found = finding(*args, **kwargs)
		os.rename(job.monitor, f'{top}/moved')
		os.symlink(other, job.monitor)
		return found
	monkeypatch.setattr(rv, 'find_job', linked)
	what = job.monitor if form == 'the_whole_job' else f'{job.monitor}/a.txt'
	code, stdout, err = restore(tmp_path, capsys, what, '--in-place', '--yes', '--version', '0')
	assert code == 0, (stdout, err)
	assert tree(other) == {'a.txt': 'v0'} and os.path.islink(job.monitor)
