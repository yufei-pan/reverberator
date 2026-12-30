'''
How a restore ends: with what it could do, a line for what it could not, and never "done" over a short result (round 0.56.7).
'''
import errno
import json
import os
import shutil
import stat
import subprocess
import sys
import tempfile
import time
from collections import OrderedDict

import pytest

import reverberator as rv
from tests.harness import access_list, run_backup, seed_monitor, shm_held, write_rule
from tests.test_pool_short_listing import vault  # noqa: F401 (a fixture)
from tests.test_restore import Terminal, another_users, backup, destination, restore, tree, version_path, versions, write
from tests.test_restore_in_place import asides, mark, twenty_files
from tests.test_status_command import daemon_record, job_record, write_state

pytestmark = pytest.mark.unit


@pytest.fixture(autouse=True)
def _fast(poll_fast):
	return poll_fast


def marker_of(target):
	return rv.read_restore_marker(target)


# ---- a target that fills up: a real one, the test container's /dev/shm, a tmpfs of 64 MiB
#
# the one rule: once a batch's copies ended, what the ones that found no room wrote goes, and each of them is copied once more, alone, the one that takes least first, until one finds none again. a folder that
# finds no room ends the batch so, and is made once more. Nothing is asked of the disk but the copies themselves

SHM = '/dev/shm'


@pytest.fixture
def small():
	'''A folder on a small filesystem of its own, SHM, which one test at a time fills.'''
	if not os.path.ismount(SHM) or shutil.disk_usage(SHM).total > 128 << 20:
		pytest.skip(f'{SHM} is not the small filesystem of a test container')
	with shm_held(alone=True), tempfile.TemporaryDirectory(dir=SHM) as folder:
		yield folder


def leave(folder, pages):
	'''Fill the filesystem of folder, by a file in it, until that many of its pages (4 KiB on a tmpfs) are free, and give the file.'''
	filler, st = os.path.join(folder, 'filler'), os.statvfs(folder)
	with open(filler, 'wb') as f:
		os.posix_fallocate(f.fileno(), 0, (st.f_bavail - pages) * st.f_frsize)
	return filler


def files_in_proj(job, count, size):
	files = {f'proj/{number:04}.txt': 'n' * size for number in range(count)}
	seed_monitor(job, files)
	run_backup(job)
	write_rule(job)
	return {rel[len('proj/'):]: text for rel, text in files.items()}


def put(job, rel, size):
	'''A file of size random bytes at rel under the monitored proj: its copy takes its length, as there is no hole to keep.'''
	path = os.path.join(job.monitor, 'proj', rel)
	os.makedirs(os.path.dirname(path), exist_ok=True)
	with open(path, 'wb') as f:
		f.write(os.urandom(size))


def walked_in_order(monkeypatch):
	'''The walk in the order of the paths: what a filesystem lists first is its own affair.'''
	walk = rv.iter_version_entries
	monkeypatch.setattr(rv, 'iter_version_entries', lambda *args, **kwargs: iter(sorted(walk(*args, **kwargs), key=lambda entry: entry[0])))


def tried_copies(monkeypatch):
	'''The names of the sources a restore copies, as it goes to copy each.'''
	copy_command, tried = rv.copy_command, []

	def copying(source, dest):
		tried.append(os.path.basename(source))
		return copy_command(source, dest)
	monkeypatch.setattr(rv, 'copy_command', copying)
	return tried


def failed_names(err):
	return [line.split(':')[0][len('FAILED '):] for line in err.splitlines() if line.startswith('FAILED ')]


def run_full(job, tmp_path, capsys, monkeypatch, out, *extra):
	'''One restore of proj into out: its exit code, stdout, the names it failed and how many files it went to copy.'''
	with monkeypatch.context() as patched:
		tried = tried_copies(patched)
		code, stdout, err = restore(tmp_path, capsys, f'{job.monitor}/proj', out, '--version', '0', *extra)
	return code, stdout, failed_names(err), len(tried)


def restored_files(target):
	'''The files of target, by their paths below it, the marker apart: no partial copy is left, and the marker says nothing of copies that are not on disk.'''
	found = sorted(os.path.relpath(os.path.join(folder, name), target) for folder, _, names in os.walk(target) for name in names)
	assert not [name for name in found if name.endswith(rv.PARTIAL_COPY_SUFFIX)], found
	assert not {'unsynced', 'recopy'} & set(marker_of(target)), marker_of(target)
	found.remove(rv.RESTORE_MARKER_NAME)
	return found


@pytest.mark.parametrize('threads', ['1', '4'])
@pytest.mark.parametrize('bigs', [1, 2])
def test_files_larger_than_the_disk_are_named_and_the_small_ones_beside_them_restored(bigs, threads, job, tmp_path, capsys, monkeypatch, small):
	# FAILS: the small ones of the first batch find no room beside what the large one wrote, on each run again too. each is larger than the whole filesystem, whatever size the container gives it
	walked_in_order(monkeypatch)
	monkeypatch.setattr(rv, 'RESTORE_COPY_BATCH', 100)
	for number in range(bigs):
		put(job, f'a/{number}.img', shutil.disk_usage(SHM).total + (6 << 20))
	for number in range(250):
		put(job, f'n/{number:03}.txt', 2000)
	run_backup(job)
	write_rule(job)
	names = [f'proj/a/{number}.img' for number in range(bigs)]
	for _ in range(2):
		code, stdout, failed, tried = run_full(job, tmp_path, capsys, monkeypatch, small, '--threads', threads)
		assert (code, sorted(failed)) == (1, names), (tried, failed[:3], stdout)
		assert stdout.splitlines()[-1].startswith(f'{bigs} failed: run the same restore again to retry them, or again with --accept'), stdout
		assert stdout.count("reverberator-partial': No space left on device") == bigs, stdout
		assert len(restored_files(os.path.join(small, 'proj'))) == 250
	# one that was copied alone had all the room there is, and is not copied a second time; of two, one is
	assert tried == (1 if bigs == 1 else 3), tried


@pytest.mark.parametrize('threads', ['1', '4'])
@pytest.mark.parametrize('before', [0, 90, 98])
def test_two_files_that_fit_one_alone_keep_one_and_every_small_one(before, threads, job, tmp_path, capsys, monkeypatch, small):
	# FAILS: the two are copied beside each other, refuse each other and leave the small ones of their batch out. 98 small ones before them: the second ends the batch
	walked_in_order(monkeypatch)
	monkeypatch.setattr(rv, 'RESTORE_COPY_BATCH', 100)
	for number in range(before):
		put(job, f'a/{number:03}.txt', 2000)
	for number in range(2):
		put(job, f'b/{number}.img', 40 << 20)
	for number in range(200):
		put(job, f'c/{number:03}.txt', 2000)
	run_backup(job)
	write_rule(job)
	# 58.6 MiB: one of 40 MiB fits, not both
	leave(small, 15_000)
	code, stdout, failed, tried = run_full(job, tmp_path, capsys, monkeypatch, small, '--threads', threads)
	assert code == 1 and failed in (['proj/b/0.img'], ['proj/b/1.img']), (tried, failed[:3], stdout)
	assert len(restored_files(os.path.join(small, 'proj'))) == before + 201


@pytest.mark.parametrize('count, size, pages, fit, tries', [(12, 3 << 20, 640, 0, 13), (60, 2 << 20, 21 * 256, 10, None)], ids=['none_fits', 'ten_fit'])
def test_the_first_copy_refused_alone_ends_the_second_copies(count, size, pages, fit, tries, job, tmp_path, capsys, monkeypatch, small):
	# FAILS [ten_fit]: those that ran beside each other as the disk filled refuse each other. [none_fits] (pin): one of them is copied a second time, and not each, which would write what is free each time
	for number in range(count):
		put(job, f'{number:02}.img', size)
	run_backup(job)
	write_rule(job)
	leave(small, pages)
	code, stdout, failed, tried = run_full(job, tmp_path, capsys, monkeypatch, small)
	assert (code, len(failed), len(set(failed))) == (1, count - fit, count - fit) and tries in (None, tried), (tried, failed[:3], stdout)
	assert len(restored_files(os.path.join(small, 'proj'))) == fit


@pytest.mark.parametrize('size, fit', [(2000, 148), (20_000, 149)], ids=['to_the_last_block', 'with_blocks_over'])
def test_a_disk_that_small_files_fill_names_the_rest_and_keeps_its_marker(size, fit, job, tmp_path, capsys, monkeypatch, small):
	# (pin) without the block kept for it, the marker cannot be rewritten [to_the_last_block]. 500 files, room for 150 of them, the marker and its kept block taking two blocks of it
	monkeypatch.setattr(rv, 'RESTORE_COPY_BATCH', 100)
	wanted = files_in_proj(job, 500, size)
	target = os.path.join(small, 'proj')
	filler = leave(small, 150 * ((size + 4095) // 4096))
	for _ in range(2):
		code, stdout, failed, tried = run_full(job, tmp_path, capsys, monkeypatch, small)
		assert (code, len(failed), len(restored_files(target))) == (1, 500 - fit, fit), (tried, failed[:3], stdout)
	os.unlink(filler)
	if size == 2000:
		code, stdout, err = restore(tmp_path, capsys, f'{job.monitor}/proj', small, '--version', '0')
		assert (code, err) == (0, '') and tree(target) == wanted, stdout
	else:
		code, stdout, err = restore(tmp_path, capsys, f'{job.monitor}/proj', small, '--version', '0', '--accept')
		assert (code, err) == (0, '') and len(tree(target)) == fit, stdout


def test_a_sparse_file_is_copied_once_more_by_what_it_takes(job, tmp_path, capsys, monkeypatch, small):
	# FAILS: it finds no room beside what the file before it wrote, on each run again too. by its length it would come after that file, which finds none again
	walked_in_order(monkeypatch)
	put(job, '0.img', 4 << 20)
	put(job, '1.sparse', 1 << 20)
	os.truncate(os.path.join(job.monitor, 'proj', '1.sparse'), 8 << 20)
	run_backup(job)
	write_rule(job)
	leave(small, 512)
	code, stdout, failed, tried = run_full(job, tmp_path, capsys, monkeypatch, small, '--threads', '1')
	assert (code, failed, restored_files(os.path.join(small, 'proj'))) == (1, ['proj/0.img'], ['1.sparse']), stdout


@pytest.mark.parametrize('then', ['run_again', 'accept'])
def test_the_marker_is_rewritten_where_the_full_disk_takes_no_new_file(then, job, tmp_path, capsys, monkeypatch, small):
	# FAILS: the marker stays "unsynced", so --accept is refused and a run again copies everything anew. an XFS filled to the last block makes no new file, not even with one block given back
	# (run in the test VM). a tmpfs does, so it is stood in: once the copies are made, no file can be made in the target
	monkeypatch.setattr(rv, 'RESTORE_COPY_BATCH', 100)
	wanted = files_in_proj(job, 500, 2000)
	target = os.path.join(small, 'proj')
	filler = leave(small, 150)
	real_open, sync_restore, free = os.open, rv.sync_restore, []

	def opening(path, flags, *args, **kwargs):
		if free and flags & os.O_CREAT and os.path.dirname(path) == target:
			raise OSError(errno.ENOSPC, os.strerror(errno.ENOSPC), path)
		return real_open(path, flags, *args, **kwargs)

	def syncing(*args, **kwargs):
		free.append(os.statvfs(small).f_bavail)
		return sync_restore(*args, **kwargs)
	with monkeypatch.context() as patched:
		patched.setattr(os, 'open', opening)
		patched.setattr(rv, 'sync_restore', syncing)
		code, stdout, failed, tried = run_full(job, tmp_path, capsys, monkeypatch, small)
	assert free[0] == 0 and (code, len(failed), len(restored_files(target))) == (1, 352, 148), (tried, failed[:3], stdout)
	if then == 'accept':
		code, stdout, err = restore(tmp_path, capsys, f'{job.monitor}/proj', small, '--version', '0', '--accept')
		assert (code, err) == (0, '') and len(tree(target)) == 148, stdout
	else:
		os.unlink(filler)
		code, stdout, failed, tried = run_full(job, tmp_path, capsys, monkeypatch, small)
		assert (code, tried) == (0, 352) and tree(target) == wanted, stdout


def test_a_marker_longer_than_a_block_is_rewritten_on_a_full_disk(job, tmp_path, capsys, small):
	# FAILS: one block is kept, and the rewrite takes two. the record holds the path restored, six characters for each one past ASCII
	deep = '/'.join(['é' * 100] * 8)
	for number in range(5):
		put(job, f'{deep}/{number}.txt', 2000)
	run_backup(job)
	write_rule(job)
	# two for the marker, two kept, three files
	leave(small, 7)
	code, stdout, err = restore(tmp_path, capsys, f'{job.monitor}/proj/{deep}', small, '--version', '0')
	assert (code, len(failed_names(err)), len(restored_files(os.path.join(small, 'é' * 100)))) == (1, 2, 3), (stdout, err)


def test_a_run_killed_before_the_markers_rewrite_is_in_place_leaves_the_claims(job, tmp_path, capsys, monkeypatch):
	# (pin) the rewrite lies under a partial name until its rename: killed before that, the claim's marker stands whole, and the run again removes the partial
	wanted = files_in_proj(job, 3, 10)
	out = destination(tmp_path)
	target = os.path.join(out, 'proj')
	marker, rename, placed = os.path.join(target, rv.RESTORE_MARKER_NAME), os.rename, []

	def killing(source, dest, *args, **kwargs):
		if dest == marker:
			placed.append(source)
			if len(placed) == 2:
				os._exit(9)
		return rename(source, dest, *args, **kwargs)
	child = os.fork()
	if not child:
		status = 1
		try:
			monkeypatch.setattr(os, 'rename', killing)
			status = restore(tmp_path, capsys, f'{job.monitor}/proj', out, '--version', '0')[0]
		finally:
			os._exit(status)
	assert os.waitstatus_to_exitcode(os.waitpid(child, 0)[1]) == 9
	assert marker_of(target)['unsynced'] and len([name for name in os.listdir(target) if name.endswith(rv.PARTIAL_COPY_SUFFIX)]) == 1, os.listdir(target)
	code, stdout, err = restore(tmp_path, capsys, f'{job.monitor}/proj', out, '--version', '0')
	assert (code, err) == (0, '') and tree(target) == wanted, stdout


@pytest.mark.parametrize('error', [errno.ENOSPC, errno.EDQUOT], ids=['full', 'quota'])
def test_a_folder_that_finds_no_room_beside_a_large_copy_is_made_once_more(error, job, tmp_path, capsys, monkeypatch, small):
	# FAILS: nothing in the folder is restored, on each run again too. a folder takes a block on ext4 and none on a tmpfs, so its refusal on a disk without a free one is stood in; it is met once the large copy filled the disk
	walked_in_order(monkeypatch)
	put(job, 'a/0.img', shutil.disk_usage(SHM).total + (6 << 20))
	for number in range(20):
		put(job, f'n/{number:03}.txt', 2000)
	run_backup(job)
	write_rule(job)
	make_restore_folder, asked = rv.make_restore_folder, []

	def making(dest):
		if dest.endswith('/n'):
			deadline = time.monotonic() + 60
			while not asked and os.statvfs(small).f_bavail and time.monotonic() < deadline:
				time.sleep(0.01)
			asked.append(dest)
			if not os.statvfs(small).f_bavail:
				raise OSError(error, os.strerror(error), dest)
		return make_restore_folder(dest)
	monkeypatch.setattr(rv, 'make_restore_folder', making)
	code, stdout, failed, tried = run_full(job, tmp_path, capsys, monkeypatch, small)
	assert (code, len(asked), failed) == (1, 2, ['proj/a/0.img']), (tried, stdout)
	assert len(restored_files(os.path.join(small, 'proj'))) == 20


def test_folders_that_find_no_room_are_each_named(job, tmp_path, capsys, monkeypatch, small):
	# (pin) the refusal of the mkdir, which a tmpfs does not give, is stood in
	seed_monitor(job, {f'proj/{number:02}/a.txt': '' for number in range(30)})
	run_backup(job)
	write_rule(job)
	make_restore_folder, made = rv.make_restore_folder, set()

	def making(dest):
		made.add(dest)
		if len(made) > 5:
			raise OSError(errno.ENOSPC, os.strerror(errno.ENOSPC), dest)
		return make_restore_folder(dest)
	monkeypatch.setattr(rv, 'make_restore_folder', making)
	code, stdout, err = restore(tmp_path, capsys, f'{job.monitor}/proj', small, '--version', '0')
	assert (code, len(made), len(failed_names(err))) == (1, 30, 25), (len(made), stdout)


def test_a_run_that_copies_everything_again_goes_on_where_a_file_finds_no_room_beside_the_new_copies(job, tmp_path, capsys, monkeypatch, small):
	# FAILS: the new copies of the batch lie beside the old ones until it ends, and the large file finds no room on this run and on each run again, which copies everything again
	walked_in_order(monkeypatch)
	for number in range(60):
		put(job, f'a/{number:02}.txt', 2000)
	put(job, 'b/0.img', 1014 * 4096)
	run_backup(job)
	write_rule(job)
	target = os.path.join(small, 'proj')
	assert restore(tmp_path, capsys, f'{job.monitor}/proj', small, '--version', '0')[0] == 0
	os.chmod(target, 0o700)
	rv.write_restore_marker(target, job.job_name, 'proj', versions(job)[0], unsynced=True, made=True)
	leave(small, 1024)
	code, stdout, failed, tried = run_full(job, tmp_path, capsys, monkeypatch, small, '--threads', '1')
	assert (code, failed, tried, sorted(os.listdir(target))) == (0, [], 62, ['a', 'b']), stdout


def test_what_is_copied_once_more_is_what_found_no_room_alone(job, tmp_path, capsys, monkeypatch):
	# a full disk and a quota used up are no room; a copy that lost some metadata alone counts as made, whatever the cause, and stays; another error is none that room mends
	said = {'0': "error writing '{}': No space left on device", '1': "cannot create regular file '{}': Disk quota exceeded", '2': "preserving permissions for '{}': No space left on device", '3': "error writing '{}': Input/output error"}
	seed_monitor(job, {f'proj/{name}': name * 10 for name in said})
	run_backup(job)
	write_rule(job)
	out, copy_command, tried = destination(tmp_path), rv.copy_command, []
	# one that cannot be looked at in the vault is copied all the same, and goes first
	monitored_stat = rv.monitored_stat
	monkeypatch.setattr(rv, 'monitored_stat', lambda path: path.endswith('/proj/1') or monitored_stat(path))
	# what the refused ones wrote is gone as the others go in place: of those, 2 is the one that does
	place_new_entry, wrote, left = rv.place_new_entry, {}, []

	def copying(source, dest):
		name = os.path.basename(source)
		tried.append(name)
		if tried.count(name) > 1:
			return copy_command(source, dest)
		wrote[name] = dest
		return ['sh', '-c', 'cp "$1" "$2"; echo "cp: $3" >&2; exit 1', 'sh', source, dest, said[name].format(dest)]

	def placing(temp, dest, *args):
		if os.path.basename(dest) == '2':
			left.extend(os.path.lexists(wrote[name]) for name in '01')
		return place_new_entry(temp, dest, *args)
	monkeypatch.setattr(rv, 'copy_command', copying)
	monkeypatch.setattr(rv, 'place_new_entry', placing)
	code, stdout, err = restore(tmp_path, capsys, f'{job.monitor}/proj', out, '--version', '0')
	assert (code, sorted(tried), failed_names(err)) == (1, ['0', '0', '1', '1', '2', '3'], ['proj/3']), err
	assert (tried[4:], left) == (['1', '0'], [False, False])
	assert restored_files(os.path.join(out, 'proj')) == ['0', '1', '2'] and 'WARNING proj/2: copied without all of its metadata' in err, err


@pytest.mark.parametrize('at, folder_refused, copied, there', [(1, False, '012', []), (2, False, '0120', ['n/2']), (1, True, '01', [])], ids=['the_batch', 'one_copied_once_more', 'a_folder'])
def test_nothing_is_tried_once_more_after_a_look_stopped_the_walk(at, folder_refused, copied, there, job, tmp_path, capsys, monkeypatch):
	# a disk that joined the pool, or went: no look comes after the one that stops the walk, so what is made then would go in place unseen. 0 and 1 find no room at first
	walked_in_order(monkeypatch)
	seed_monitor(job, {'proj/0': '0', 'proj/1': '1', 'proj/n/2': '2'})
	run_backup(job)
	write_rule(job)
	out, copy_command, make_restore_folder, restore_look, tried, asked, looks = destination(tmp_path), rv.copy_command, rv.make_restore_folder, rv.restore_look, [], [], []

	def copying(source, dest):
		tried.append(os.path.basename(source))
		if tried[-1] == '2' or tried.count(tried[-1]) > 1:
			return copy_command(source, dest)
		return ['sh', '-c', 'echo half > "$1"; echo "cp: error writing \'$1\': No space left on device" >&2; exit 1', 'sh', dest]

	def making(dest):
		asked.append(os.path.basename(dest))
		if folder_refused:
			raise OSError(errno.ENOSPC, os.strerror(errno.ENOSPC), dest)
		return make_restore_folder(dest)

	def looking(disks, folder, report, rel):
		looks.append(folder)
		if len(looks) == at:
			report.fail(rel, 'a disk of the pool went')
			raise rv.RestoreStopped
		return restore_look(disks, folder, report, rel)
	monkeypatch.setattr(rv, 'copy_command', copying)
	monkeypatch.setattr(rv, 'make_restore_folder', making)
	monkeypatch.setattr(rv, 'restore_look', looking)
	code, stdout, err = restore(tmp_path, capsys, f'{job.monitor}/proj', out, '--version', '0')
	assert (code, ''.join(tried), asked, restored_files(os.path.join(out, 'proj'))) == (1, copied, ['n'], there), err


def test_a_stop_while_a_file_is_copied_once_more_leaves_nothing_half_made(job, tmp_path, capsys, monkeypatch):
	wanted = files_in_proj(job, 5, 2000)
	out, copy_command, tried = destination(tmp_path), rv.copy_command, []
	target = os.path.join(out, 'proj')

	def copying(source, dest):
		tried.append(source)
		if len(tried) > 5:
			rv.RESTORE_STOP.set()
			return ['sh', '-c', 'echo half > "$1"; sleep 60', 'sh', dest]
		if os.path.basename(source) in ('0001.txt', '0003.txt'):
			return ['sh', '-c', 'echo "cp: error writing \'$1\': No space left on device" >&2; exit 1', 'sh', dest]
		return copy_command(source, dest)
	with monkeypatch.context() as patched:
		patched.setattr(rv, 'copy_command', copying)
		code, stdout, err = restore(tmp_path, capsys, f'{job.monitor}/proj', out, '--version', '0')
	# the rest of the batch was in place by then
	assert (code, len(tried), restored_files(target)) == (rv.EXIT_COMMAND_FAILED, 6, ['0000.txt', '0002.txt', '0004.txt']), err
	rv.RESTORE_STOP.clear()
	code, stdout, err = restore(tmp_path, capsys, f'{job.monitor}/proj', out, '--version', '0')
	assert (code, err) == (0, '') and tree(target) == wanted, stdout


def test_the_kept_block_is_given_back_where_no_rewrite_takes_it(job, tmp_path, capsys, monkeypatch):
	# a run that copies everything again and fails an entry leaves the marker as it is
	files_in_proj(job, 3, 10)
	out = destination(tmp_path)
	target = os.path.join(out, 'proj')
	mark(target, job, 'proj', versions(job)[0].name)
	rv.write_restore_marker(target, job.job_name, 'proj', versions(job)[0], unsynced=True)
	copy_command = rv.copy_command
	monkeypatch.setattr(rv, 'copy_command', lambda source, dest: ['false'] if source.endswith('0001.txt') else copy_command(source, dest))
	code, stdout, _ = restore(tmp_path, capsys, f'{job.monitor}/proj', out, '--version', '0')
	assert code == 1 and sorted(os.listdir(target)) == [rv.RESTORE_MARKER_NAME, '0000.txt', '0002.txt'] and marker_of(target)['recopy'] == 'cut', (os.listdir(target), stdout)


# ---- a disk of the vault's pool that goes while the restore runs

def test_a_disk_of_the_vaults_pool_that_went_while_an_accept_walked_is_said(job, vault, fake_pool, tmp_path, capsys, monkeypatch):  # noqa: F811
	# FAILS: exit 0, no line, the marker gone, and the folders that only that disk holds left as the restore made them
	out = destination(tmp_path)
	assert restore(tmp_path, capsys, f'{job.monitor}/photos', out, '--version', '1')[0] == 0
	target = os.path.join(out, 'photos')
	os.chmod(target, 0o700)
	rv.write_restore_marker(target, job.job_name, 'photos', versions(job)[1], made=True)
	v1, remove_stale_partials, went = vault.at('v1'), rv.remove_stale_partials, []

	def going(*args, **kwargs):
		if not went:
			went.append(True)
			vault.hide('v1', vault.rel)
			os.rename(v1, str(tmp_path / 'unmounted'))
			os.mkdir(v1)
			fake_pool.drop(v1)
		return remove_stale_partials(*args, **kwargs)
	monkeypatch.setattr(rv, 'remove_stale_partials', going)
	code, stdout, err = restore(tmp_path, capsys, f'{job.monitor}/photos', out, '--version', '1', '--accept')
	assert went and code == 1, (stdout, err)
	assert f'The vault may be incomplete: disk {v1} of pool {job.vault} is not mounted. So entries no run of this restore met may be missing from {target}, and a folder of the version that this run did not see keeps the restore\'s own owner and mode: ' in stdout, stdout


@pytest.mark.parametrize('how', ['unmounted', 'taken_out_of_the_list'])
@pytest.mark.parametrize('what', ['a_folder', 'a_file', 'an_accept'])
def test_a_disk_of_the_vaults_pool_that_went_while_the_question_was_open_is_said(what, how, job, vault, fake_pool, tmp_path, capsys, monkeypatch):  # noqa: F811
	# FAILS on 0.56.7: exit 0, no line, with the marker gone and a1 to a3 missing (of a folder and an --accept, only where the disk was taken out of the pool's list while it stays mounted, as each looks at the pool as it
	# begins; of a file, either way). The pool is held to what it was before the versions were listed
	out, rel = destination(tmp_path), 'photos/2019/b1' if what == 'a_file' else 'photos'
	target = os.path.join(out, os.path.basename(rel))
	if what == 'an_accept':
		assert restore(tmp_path, capsys, f'{job.monitor}/photos', out, '--version', '1')[0] == 0
		os.chmod(target, 0o700)
		rv.write_restore_marker(target, job.job_name, 'photos', versions(job)[1], made=True)
	v1, choose_version = vault.at('v1'), rv.choose_version
	def choosing(*args, **kwargs):
		picked = choose_version(*args, **kwargs)
		vault.hide('v1', vault.rel)
		if how == 'unmounted':
			os.rename(v1, str(tmp_path / 'unmounted'))
			os.mkdir(v1)
			fake_pool.drop(v1)
		else:
			fake_pool.leave(job.vault, v1)
		return picked
	monkeypatch.setattr(rv, 'choose_version', choosing)
	code, stdout, err = restore(tmp_path, capsys, f'{job.monitor}/{rel}', out, '--version', '1', *(['--accept'] if what == 'an_accept' else []))
	why = f'disk {v1} of pool {job.vault} is not mounted' if how == 'unmounted' else f'disk {v1} left pool {job.vault} during this step'
	assert code == 1 and err == f'Warning: {why}: {job.job_vault} may be incomplete\n' and (f'The vault may be incomplete: {why}' in stdout) is (what != 'a_file'), (stdout, err)
	if what == 'a_file':
		assert open(target).read() == 'b1'
	elif what == 'a_folder':
		assert marker_of(target) is not None


@pytest.mark.parametrize('what', ['a_version_asked_for', 'an_unfinished_restore', 'a_path_never_backed_up'])
def test_a_disk_of_the_vaults_pool_that_went_before_a_refusal_is_said_with_it(what, job, vault, fake_pool, tmp_path, capsys, monkeypatch):  # noqa: F811
	# FAILS: no word that the vault may be incomplete, with "V1 is not kept" (of an unfinished restore "no run can finish it ... Move <target> aside and restore it fresh") or "was never backed up", of what the disk that went holds
	out = destination(tmp_path)
	target = os.path.join(out, 'photos')
	rel = 'photos/2019/b1' if what == 'a_path_never_backed_up' else 'photos'
	argv = [f'{job.monitor}/{rel}', out]
	if what == 'an_unfinished_restore':
		assert restore(tmp_path, capsys, f'{job.monitor}/photos', out, '--version', '1')[0] == 0
		os.chmod(target, 0o700)
		rv.write_restore_marker(target, job.job_name, 'photos', versions(job)[1], made=True)
	else:
		argv += ['--version', '1']
	disk, real, gone = vault.at('v2' if what == 'a_path_never_backed_up' else 'v1'), rv.vault_pool_warning, []
	def warning(*args, **kwargs):
		found = real(*args, **kwargs)
		if not gone:
			gone.append(True)
			fake_pool.leave(job.vault, disk)
			# what that disk alone holds is not shown: a file of V1, or V1 whole
			if what == 'a_path_never_backed_up':
				os.unlink(os.path.join(job.vault, vault.rel, 'b1'))
			else:
				for name in os.listdir(job.job_vault):
					if name.startswith('V1--'):
						os.rename(os.path.join(job.job_vault, name), str(tmp_path / name))
		return found
	monkeypatch.setattr(rv, 'vault_pool_warning', warning)
	code, stdout, err = restore(tmp_path, capsys, *argv)
	assert gone and f'Warning: disk {disk} left pool {job.vault} during this step: {job.job_vault} may be incomplete\n' in err, (code, stdout, err)
	assert code == rv.EXIT_USAGE and ('was never backed up' if what == 'a_path_never_backed_up' else 'V1 is not kept') in err and 'aside' not in err and 'no run can finish' not in err, err


@pytest.mark.parametrize('how', ['unmounted', 'taken_out_of_the_list'])
def test_a_disk_of_the_vaults_pool_that_went_while_a_file_alone_was_copied_is_said(how, job, vault, fake_pool, tmp_path, capsys, monkeypatch):  # noqa: F811
	# FAILS: exit 0 and no line: a file alone was not looked at again once its copy ended, as a folder is at the end of its walk
	out, v1, real, gone = destination(tmp_path), vault.at('v1'), rv.finish_restore_copies, []
	def finishing(*args, **kwargs):
		real(*args, **kwargs)
		if not gone:
			gone.append(True)
			vault.hide('v1', vault.rel)
			if how == 'unmounted':
				os.rename(v1, str(tmp_path / 'unmounted'))
				os.mkdir(v1)
				fake_pool.drop(v1)
			else:
				fake_pool.leave(job.vault, v1)
	monkeypatch.setattr(rv, 'finish_restore_copies', finishing)
	code, stdout, err = restore(tmp_path, capsys, f'{job.monitor}/photos/2019/b1', out, '--version', '1')
	why = f'disk {v1} of pool {job.vault} is not mounted' if how == 'unmounted' else f'disk {v1} left pool {job.vault} during this step'
	assert gone and (code, err) == (rv.EXIT_COMMAND_FAILED, f'Warning: {why}: {job.job_vault} may be incomplete\n'), (code, stdout, err)
	assert open(os.path.join(out, 'b1')).read() == 'b1'


def test_the_warning_after_a_file_alone_stands_on_a_line_of_its_own_beside_the_progress_line(job, vault, fake_pool, tmp_path, capsys, monkeypatch):  # noqa: F811
	# FAILS: "restored 0 entries, 0 BWarning: disk ... may be incomplete" on one line, and it is the one line that says why the exit is 1
	out, v1, real, gone = destination(tmp_path), vault.at('v1'), rv.finish_restore_copies, []
	def finishing(*args, **kwargs):
		real(*args, **kwargs)
		if not gone:
			gone.append(True)
			vault.hide('v1', vault.rel)
			fake_pool.leave(job.vault, v1)
	monkeypatch.setattr(rv, 'finish_restore_copies', finishing)
	monkeypatch.setattr(rv, 'RESTORE_PROGRESS_TERMINAL_SECONDS', 0)
	# the wait for the copy goes round once at least: a copy this small can be over before it is asked for, and then no progress line is written
	by_the_pool, asked = rv.again_by_the_pool, []
	monkeypatch.setattr(rv, 'again_by_the_pool', lambda pending, mcae: by_the_pool(pending, mcae) or not asked and not asked.append(True))
	monkeypatch.setattr(sys.stderr, 'isatty', lambda: True)
	code, stdout, err = restore(tmp_path, capsys, f'{job.monitor}/photos/2019/b1', out, '--version', '1')
	assert gone and code == rv.EXIT_COMMAND_FAILED and 'restored ' in err, (code, stdout, err)
	assert f'Warning: disk {v1} left pool {job.vault} during this step: {job.job_vault} may be incomplete' in err.replace('\r', '\n').split('\n'), err


def test_a_disk_of_the_vaults_pool_that_went_while_the_list_was_on_screen_is_said_before_a_refusal_at_the_prompt(job, vault, fake_pool, tmp_path, capsys, monkeypatch):  # noqa: F811
	# FAILS: "V1 does not hold that path" with no word that a disk of the vault's pool is gone, which is why it may not
	out, v1, gone = destination(tmp_path), vault.at('v1'), []
	class Answering(Terminal):
		def readline(self):
			if gone:
				return 'q\n'
			gone.append(True)
			fake_pool.leave(job.vault, v1)
			# V1 goes with it, from the pool's view and from both disks, so that none is left to tell of it
			for top in (job.vault, vault.at('v1'), vault.at('v2')):
				shutil.rmtree(os.path.join(top, vault.versions[1]))
			return '1\n'
	monkeypatch.setattr(sys, 'stdin', Answering())
	code, stdout, err = restore(tmp_path, capsys, f'{job.monitor}/photos/2019', out)
	warning = f'Warning: disk {v1} left pool {job.vault} during this step: {job.job_vault} may be incomplete\n'
	assert gone and code == rv.EXIT_COMMAND_FAILED and err.count(warning) == 1 and 'Cancelled' in err, (code, stdout, err)
	assert err.index(warning) < err.index('V1 does not hold that path'), err


def test_a_disk_of_the_vaults_pool_that_went_before_the_list_was_made_is_said_where_there_is_no_version_to_list(job, vault, fake_pool, tmp_path, capsys, monkeypatch):  # noqa: F811
	# FAILS: "No kept version holds that path", exit 2, alone: the disk that holds the file's one copy went after the look that found it
	out, v2, real = destination(tmp_path), vault.at('v2'), rv.restore_candidates
	def listing(*args, **kwargs):
		fake_pool.leave(job.vault, v2)
		for top in (job.vault, v2):
			os.unlink(os.path.join(top, vault.rel, 'b1'))
		return real(*args, **kwargs)
	monkeypatch.setattr(rv, 'restore_candidates', listing)
	monkeypatch.setattr(sys, 'stdin', Terminal())
	code, stdout, err = restore(tmp_path, capsys, f'{job.monitor}/photos/2019/b1', out)
	assert code == rv.EXIT_USAGE and 'No kept version holds that path' in err, (code, stdout, err)
	assert f'Warning: disk {v2} left pool {job.vault} during this step: {job.job_vault} may be incomplete\n' in err, err


@pytest.mark.parametrize('when', ['before_the_walk', 'in_the_walk'])
def test_a_disk_of_the_vaults_pool_that_went_while_a_restore_ran_is_said(when, job, vault, fake_pool, tmp_path, capsys, monkeypatch):  # noqa: F811
	# FAILS: exit 0 with b1 to b3 alone, the marker gone, no line: a disk unmounted has no folder there, so it tells nothing, as one that never held any
	v1, out = vault.at('v1'), destination(tmp_path)
	shelf = str(tmp_path / 'unmounted')
	restore_entry, make_restore_folder, went = rv.restore_entry, rv.make_restore_folder, []

	def goes():
		if not went:
			went.append(True)
			vault.hide('v1', vault.rel)
			os.rename(v1, shelf)
			os.mkdir(v1)
			fake_pool.drop(v1)

	def restoring(*args, **kwargs):
		if when == 'before_the_walk':
			goes()
		return restore_entry(*args, **kwargs)

	def making(dest):
		if when == 'in_the_walk':
			goes()
		return make_restore_folder(dest)
	with monkeypatch.context() as patched:
		patched.setattr(rv, 'restore_entry', restoring)
		patched.setattr(rv, 'make_restore_folder', making)
		code, stdout, err = restore(tmp_path, capsys, f'{job.monitor}/photos', out, '--version', '1')
	target = os.path.join(out, 'photos')
	assert went and code == 1, (stdout, err)
	assert sorted(name for name, text in tree(target).items() if text is not None and name != rv.RESTORE_MARKER_NAME) == ['2019/b1', '2019/b2', '2019/b3']
	assert f'The vault may be incomplete: disk {v1} of pool {job.vault} is not mounted. So entries this run did not meet may be missing: run the same restore again once that is fixed' in stdout
	assert marker_of(target) is not None
	os.rmdir(v1)
	os.rename(shelf, v1)
	fake_pool.mount(v1)
	vault.show('v1')
	code, stdout, err = restore(tmp_path, capsys, f'{job.monitor}/photos', out, '--version', '1')
	assert (code, err) == (0, '') and sorted(name for name, text in tree(target).items() if text is not None) == [f'2019/{name}' for name in ('a1', 'a2', 'a3', 'b1', 'b2', 'b3')], stdout


# ---- --accept over a folder that cannot be listed

def test_an_accepted_restore_whose_walk_could_not_list_a_folder_fails(job, tmp_path, capsys, monkeypatch):
	# FAILS: a warning and exit 0, though what lies below that folder keeps the restore's own owner and mode, and no run gives it its own
	seed_monitor(job, {'proj/a.txt': 'a', 'proj/src/sub/b.txt': 'b'})
	run_backup(job)
	write_rule(job)
	out = destination(tmp_path)
	assert restore(tmp_path, capsys, f'{job.monitor}/proj', out, '--version', '0')[0] == 0
	target = os.path.join(out, 'proj')
	os.chmod(target, 0o700)
	[version] = rv.list_versions(job.job_vault)
	rv.write_restore_marker(target, job.job_name, 'proj', version, made=True, new=True)
	held, scandir = os.path.join(version.path, 'proj', 'src'), os.scandir

	def failing(path='.'):
		if path == held:
			raise OSError(errno.EIO, os.strerror(errno.EIO), path)
		return scandir(path)
	monkeypatch.setattr(os, 'scandir', failing)
	code, stdout, err = restore(tmp_path, capsys, f'{job.monitor}/proj', out, '--version', '0', '--accept')
	line = f'FAILED proj/src: unreadable in the vault: [Errno 5] Input/output error: {held!r}; what could not be read there keeps what the restore gave it'
	assert code == 1 and line in stdout.splitlines() and line in err.splitlines(), (stdout, err)
	assert stdout.startswith(f'Kept {target} as it is, restored from V0: gave 2 folders their own metadata, copied nothing, but with the failures below\n'), stdout


# ---- a marker that cannot be written

@pytest.mark.parametrize('step', ['the_write', 'its_folders_sync'])
def test_a_folder_whose_marker_could_not_be_written_is_taken_back(step, job, tmp_path, capsys, monkeypatch):
	# FAILS [the_write]: the empty folder stays, and the same restore run again says that it already exists. Where the marker is there and its folder's sync failed, the
	# folder stays (pin) and a run again picks it up
	wanted = twenty_files(job)
	out = destination(tmp_path)
	target = os.path.join(out, 'proj')
	with monkeypatch.context() as patched:
		def full(*args, **kwargs):
			raise OSError(errno.ENOSPC, os.strerror(errno.ENOSPC))
		if step == 'the_write':
			patched.setattr(rv, 'partial_copy_path', full)
		else:
			patched.setattr(rv, 'fsync_target_folder', full)
		code, stdout, err = restore(tmp_path, capsys, f'{job.monitor}/proj', out, '--version', '0')
	failed = 'FAILED proj: cannot write its marker and make it durable: [Errno 28] No space left on device'
	assert code == 1 and failed in stdout.splitlines(), (stdout, err)
	if step == 'the_write':
		assert os.listdir(out) == [] and stdout.splitlines() == [f'Restored 0 entries (0 B) from V0 to {target}', failed]
	else:
		assert os.listdir(target) == [rv.RESTORE_MARKER_NAME] and stdout.splitlines()[-1] == f'Left {target} private (mode 0700), as not everything was restored'
	code, stdout, err = restore(tmp_path, capsys, f'{job.monitor}/proj', out, '--version', '0')
	assert (code, err) == (0, '') and tree(target) == wanted, stdout


def test_a_marker_that_cannot_be_written_into_the_empty_monitored_path_leaves_it(job, tmp_path, capsys, monkeypatch):
	# pin: the folder is not this run's to take back: it was there, empty, as a disk that replaces the one lost leaves it
	seed_monitor(job, {'a.txt': 'a'})
	run_backup(job)
	write_rule(job)
	os.unlink(f'{job.monitor}/a.txt')

	def full(*args, **kwargs):
		raise OSError(errno.ENOSPC, os.strerror(errno.ENOSPC))
	monkeypatch.setattr(rv, 'partial_copy_path', full)
	code, stdout, err = restore(tmp_path, capsys, job.monitor, '--in-place', '--yes', '--version', '0')
	assert code == 1 and 'cannot write its marker and make it durable' in stdout and os.path.isdir(job.monitor), (stdout, err)


# ---- the room a whole job in place needs

@pytest.mark.parametrize('newest', ['holds_far_more', 'is_empty'])
def test_a_whole_job_in_place_is_asked_for_the_room_of_the_version_it_restores(newest, job, tmp_path, capsys, monkeypatch):
	# FAILS: [holds_far_more] exit 2, as V1, the newest, does not fit, though V0, which is asked for, does, and no flag passes that. [is_empty] V1 is what a backup of the new, empty disk made: exit 0
	# but for a line that V0 may not fit, and the disk fills
	size = 100_000 if newest == 'holds_far_more' else 300_000
	seed_monitor(job, {'good.txt': 'g' * size})
	run_backup(job)
	if newest == 'holds_far_more':
		seed_monitor(job, {'junk': 'j' * 400_000})
		backup(job, ('junk', 'create'))
	else:
		os.remove(f'{job.monitor}/good.txt')
		backup(job, ('good.txt', 'delete'))
	write_rule(job)
	shutil.rmtree(job.monitor)
	os.mkdir(job.monitor)
	statvfs = os.statvfs
	small = os.statvfs_result((4096, 1, 200_000, 200_000, 200_000, 100, 50, 50, 0, 255))
	monkeypatch.setattr(os, 'statvfs', lambda path: small if os.fspath(path) == job.monitor else statvfs(path))
	code, stdout, err = restore(tmp_path, capsys, job.monitor, '--in-place', '--version', '0', '--yes')
	if newest == 'holds_far_more':
		assert code == 0 and 'may not fit' not in err and tree(job.monitor) == {'good.txt': 'g' * size}, (stdout, err)
	else:
		assert (code, stdout) == (rv.EXIT_USAGE, '') and f' has {rv.show_size(200_000)} free, less than the {rv.show_size(size)} that V0 takes in the vault; ' in err, (stdout, err)
		assert os.listdir(job.monitor) == []


# ---- what a restore in place moves aside

def test_what_was_moved_aside_is_left_out_where_its_old_name_was(job, tmp_path, capsys):
	# FAILS: the next version holds the cache, under the name the restore gave the folder, as the pattern says where it lies: 300 GB of it can push every old version out of a size limit
	skip_list = rv.SkipList(job.monitor, ['/www/cache/', '/www/*.log'])
	seed_monitor(job, {'www/index': 'v0', 'www/cache/big': 'b' * 1000, 'www/a.log': 'l'})
	run_backup(job, skip_list=skip_list)
	write_rule(job)
	code, stdout, err = restore(tmp_path, capsys, f'{job.monitor}/www', '--in-place', '--version', '0')
	assert (code, err) == (0, ''), stdout
	[aside] = asides(job.monitor, 'www')
	backup(job, (aside + '/', 'move', 'www/'), ('www/', 'create'), skip_list=skip_list)
	wanted = {'www/': None, 'www/index': 'v0', f'{aside}/': None, f'{aside}/index': 'v0'}
	assert tree(version_path(job, 1)) == wanted
	assert os.path.exists(f'{job.monitor}/{aside}/cache/big')
	# and so by a comparison of the whole tree, which finds nothing to do
	assert rv.do_backup(OrderedDict(), job_name=job.job_name, monitor_path=job.monitor, vault_path=job.vault, only_sync_attributes=True, keep_n_versions=0, backup_size_limit='0',
		skip_list=skip_list)[2] is not True or tree(version_path(job, versions(job)[-1].number)) == wanted


def test_a_pattern_for_what_restores_move_aside_goes_on_matching():
	# pin: a list that leaves them out by the name the restore gave. FAILS: the second list, below an aside; a name that only looks like one is a name of its own
	aside = 'www.before-restore-2026-12-26_15-00-00'
	skip_list = rv.SkipList('/m', ['*.before-restore-*'])
	assert skip_list.skips(aside + '/') and skip_list.skips(f'a/{aside}-2') and not skip_list.skips('www/')
	skip_list = rv.SkipList('/m', ['/www/cache/'])
	assert [skip_list.skips(rel) for rel in (f'{aside}/cache/', f'{aside}-3/cache/', f'{aside}{aside[3:]}/cache/', f'{aside}x/cache/', 'www.before-restore-mine/cache/', f'a/{aside}/cache/')] == [
		True, True, True, False, False, False]


@pytest.mark.parametrize('name', ['名' * 85, 'n' * 255, 'x' * 220 + '名' * 5], ids=['three_bytes_a_character', 'one_byte', 'cut_inside_a_character'])
def test_a_name_too_long_for_the_ending_is_cut_as_it_is_moved_aside(name, job, tmp_path, capsys, monkeypatch):
	# FAILS: exit 1, "Cannot move ... aside: [Errno 36] File name too long", with no other way said
	seed_monitor(job, {name: 'v0'})
	run_backup(job)
	write_rule(job)
	path = f'{job.monitor}/{name}'
	monkeypatch.setattr(rv.time, 'strftime', lambda *_: '2026-12-26_15-00-00')
	for content in ('first', 'second'):
		write(job, name, content)
		code, stdout, err = restore(tmp_path, capsys, path, '--in-place', '--version', '0')
		assert (code, err) == (0, ''), stdout
	moved = sorted(os.listdir(job.monitor), key=len)
	assert len(moved) == 3 and name in moved
	found = {}
	for entry in moved:
		if entry != name:
			kept, _, ending = entry.partition('.before-restore-')
			assert name.startswith(kept) and len(kept) > 60 and len(os.fsencode(entry)) <= 255, entry
			with open(f'{job.monitor}/{entry}', encoding='utf-8') as f:
				found[ending] = f.read()
	assert found == {'2026-12-26_15-00-00': 'first', '2026-12-26_15-00-00-1': 'second'}


def test_a_name_with_a_line_end_is_judged_as_git_judges_it(tmp_path):
	# FAILS: under a folder whose name has a line end a list that keeps pictures alone keeps none, and a name that ends in one after what a pattern says is left out, both with no line. git is asked, where it is there
	cases = [(['*.*', '!*.jpg'], ['a\nb/', 'a\nb/x.jpg', 'x\n.jpg', 'x.txt\n', 'a\nb/x.txt']), (['*.tmp', '/secret', 'cache/'], ['x.tmp\n', 'x\n.tmp', 'secret\n', 'cache\n/', 'cache/'])]
	wanted = [[False, False, False, True, True], [False, True, False, False, True]]
	for (patterns, rels), skipped in zip(cases, wanted):
		skip_list = rv.SkipList('/m', patterns)
		assert [skip_list.skips(rel) for rel in rels] == skipped, patterns
		assert [skip_list.deciding_pattern(rel.rstrip('/'), rel.endswith('/')) is not None for rel in rels] == skipped, patterns
		if shutil.which('git'):
			repo = tmp_path / patterns[-1].strip('!*./')
			# the machine's own list of excludes has no say
			(tmp_path / 'no_excludes').write_text('')
			subprocess.run(['git', 'init', '-q', str(repo)], check=True)
			(repo / '.gitignore').write_text('\n'.join(patterns) + '\n')
			for rel in rels:
				os.makedirs(os.path.dirname(repo / rel), exist_ok=True)
				(repo / rel).mkdir(exist_ok=True) if rel.endswith('/') else (repo / rel).write_text('')
			said = subprocess.run(['git', '-C', str(repo), '-c', f'core.excludesFile={tmp_path / "no_excludes"}', 'check-ignore', '--no-index', '-z', '--stdin'], input='\0'.join(rel.rstrip('/') for rel in rels), capture_output=True, text=True).stdout.split('\0')
			assert [rel.rstrip('/') in said for rel in rels] == skipped, patterns


# ---- a version that Keep N Versions takes

@pytest.mark.parametrize('form', ['in_place', 'accept', 'into_a_folder', 'a_stopped_job'])
@pytest.mark.parametrize('version, says', [(3, False), (2, True), (1, True)])
def test_a_restore_in_place_from_a_version_about_to_go_says_so(version, says, form, job, tmp_path, capsys):
	# FAILS: no line. A tree brought back piece by piece makes a version a piece, and the one it comes from went before the last piece
	for number in range(4):
		seed_monitor(job, {'proj/a.txt': f'v{number}'})
		backup(job, *([('proj/a.txt', 'modify')] if number else []))
	write_rule(job, keep_n_versions='3')
	write_state(tmp_path, 'daemon.json', daemon_record(job))
	write_state(tmp_path, f'job-{job.job_name}.json', job_record(job, state='stopped' if form == 'a_stopped_job' else 'running'))
	target = f'{job.monitor}/proj'
	argv = {'into_a_folder': [destination(tmp_path)]}.get(form, ['--in-place'])
	if form == 'accept':
		os.chmod(target, 0o700)
		rv.write_restore_marker(target, job.job_name, 'proj', versions(job)[version], made=True)
		argv.append('--accept')
	code, stdout, err = restore(tmp_path, capsys, target, *argv, '--version', str(version))
	line = (f'Warning: V{version} goes within the next two backups, and what a restore in place changes is backed up (Keep N Versions 3): to restore more of it, stop reverberator until you have it\n'
		if says and form == 'in_place' else '')
	assert (code, err) == (0, line), stdout


# ---- lines that say what is so, and a way out that can be taken

@pytest.mark.parametrize('recopy, made', [(False, True), (True, True), (True, False)], ids=['its_copies_synced', 'its_copies_not_known_to_be_on_disk', 'and_no_restore_made_the_folder'])
def test_a_folder_that_a_run_cut_in_its_hand_over_gave_away_is_not_called_not_restored(recopy, made, job, tmp_path, capsys, monkeypatch):
	# FAILS: "nothing in it was restored" of a folder that is whole, as the run that restored it was killed among the folders' owners: --accept ends it, which the line did not say. Where the marker
	# holds a recopy, --accept is refused, and the line said it all the same
	seed_monitor(job, {'proj/a.txt': 'a', 'proj/sub/b.txt': 'b'})
	run_backup(job)
	write_rule(job)
	out = destination(tmp_path)
	target = os.path.join(out, 'proj')
	assert restore(tmp_path, capsys, f'{job.monitor}/proj', out, '--version', '0')[0] == 0
	os.chmod(target, 0o700)
	rv.write_restore_marker(target, job.job_name, 'proj', versions(job)[0], made=made, unsynced=recopy)
	another_users(monkeypatch, f'{target}/sub')
	another_users(monkeypatch, f'{version_path(job, 0)}/proj/sub')
	code, stdout, err = restore(tmp_path, capsys, f'{job.monitor}/proj', out, '--version', '0')
	way = ', which --accept finishes' if not recopy else f': move {target} aside and restore it fresh' if made else ': restore into a new folder instead'
	assert code == 1 and f'FAILED proj/sub: the folder in its place belongs to uid 1234: an earlier run was stopped as it gave the folders their owners{way}\n' in err, err
	code, stdout, err = restore(tmp_path, capsys, f'{job.monitor}/proj', out, '--version', '0', '--accept')
	assert (code, err) == (0, '') if not recopy else code == rv.EXIT_USAGE, (stdout, err)


def test_the_way_out_of_another_restores_marker_can_be_taken(job, tmp_path, capsys):
	# FAILS: "or move it out of the way", which a mount point, as a job's folder often is, cannot be, and a bind mount of the same filesystem is told by nothing
	seed_monitor(job, {'a.txt': 'a'})
	run_backup(job)
	seed_monitor(job, {'a.txt': 'b'})
	backup(job, ('a.txt', 'modify'))
	write_rule(job)
	shutil.rmtree(job.monitor)
	v0 = versions(job)[0]
	mark(job.monitor, job, '', v0.name)
	code, stdout, err = restore(tmp_path, capsys, job.monitor, '--in-place', '--yes', '--version', '1')
	way = 'move it out of the way (of a mount point, all it holds, hidden names too)'
	assert (code, stdout) == (rv.EXIT_USAGE, '') and err.endswith(f'version {v0.name}: run that restore again to finish it, or {way}\n'), err
	os.unlink(f'{job.monitor}/{rv.RESTORE_MARKER_NAME}')
	assert restore(tmp_path, capsys, job.monitor, '--in-place', '--yes', '--version', '1')[0] == 0


def test_a_root_that_another_user_owns_is_told_how_it_can_be_restored_into(job, tmp_path, capsys, monkeypatch):
	# FAILS: only "restore the whole job into a folder instead". A home folder that was made again belongs to its user: one chown does it, as the restore gives the owner back
	seed_monitor(job, {'a.txt': 'a'})
	run_backup(job)
	write_rule(job)
	os.unlink(f'{job.monitor}/a.txt')
	another_users(monkeypatch, job.monitor)
	code, stdout, err = restore(tmp_path, capsys, job.monitor, '--in-place', '--yes', '--version', '0')
	assert (code, stdout) == (rv.EXIT_USAGE, '') and err == (f'{job.monitor} belongs to uid 1234: not restoring into it; make it yours first (chown {os.geteuid()} {job.monitor}), as the restore '
		'gives it the owner that the version has, or restore the whole job into a folder instead\n')


# ---- a marker that an older release wrote

@pytest.mark.parametrize('how', ['run_again', 'accept'])
@pytest.mark.parametrize('names', [['proj/a.txt'], [f'proj/{"n" * 1000}{number}' for number in range(1000)], 'not a list'], ids=['one_name', 'a_mebibyte_of_names', 'no_list'])
def test_a_marker_that_names_entries_without_all_of_their_metadata_reads_as_one_without(names, how, job, tmp_path, capsys):
	# FAILS [no_list]: refused, as a damaged marker. [the others]: 0.56.6 says of each of them again what the run that kept it said, once more. The key is passed over, and the marker counts
	files = twenty_files(job)
	out = destination(tmp_path)
	target = os.path.join(out, 'proj')
	assert restore(tmp_path, capsys, f'{job.monitor}/proj', out, '--version', '0')[0] == 0
	os.chmod(target, 0o700)
	marker = rv.write_restore_marker(target, job.job_name, 'proj', versions(job)[0], made=True)
	with open(marker, encoding='ascii') as f:
		record = json.load(f)
	with open(marker, 'w', encoding='ascii') as f:
		json.dump({**record, 'unset': names}, f)
	assert set(marker_of(target)) == {'job', 'path', 'version', 'made'}
	code, stdout, err = restore(tmp_path, capsys, f'{job.monitor}/proj', out, '--version', '0', *(['--accept'] if how == 'accept' else []))
	assert (code, err) == (0, '') and tree(target) == files, stdout
	assert how == 'accept' or 'keeping 20 already there' in stdout


def test_an_entry_left_without_its_owner_is_copied_again_by_a_run_again(job, tmp_path, capsys, monkeypatch):
	# pin: what the list was kept for: cp says so only of an owner, a mode or times it could not set, each of which a run again compares, so it copies that entry again, and cp says it again
	seed_monitor(job, {'proj/a.txt': 'a', 'proj/bad.txt': 'b'})
	run_backup(job)
	write_rule(job)
	out = destination(tmp_path)
	copy_command = rv.copy_command

	def failing(source, dest):
		if source.endswith('bad.txt') and first:
			return ['false']
		if source.endswith('a.txt'):
			return ['sh', '-c', 'cp "$1" "$2"; echo "cp: preserving times for \'$2\': Operation not permitted" >&2; exit 1', 'sh', source, dest]
		return copy_command(source, dest)
	monkeypatch.setattr(rv, 'copy_command', failing)
	for first in (True, False):
		code, stdout, err = restore(tmp_path, capsys, f'{job.monitor}/proj', out, '--version', '0')
		assert code == (1 if first else 0) and 'WARNING proj/a.txt: copied without all of its metadata: ' in err, (stdout, err)


# ---- an access list that the target does not take

@pytest.mark.parametrize('user, group, other, narrowed, listing', [(7, 0, 0, 0o700, 'lists'), (7, 5, 0, 0o750, 'lists'), (0, 5, 5, 0o700, 'lists'), (4, 5, 0, 0o740, 'lists'), (7, 0, 0, 0o700, 'lists_none')],
	ids=['closed_to_the_group', 'readable_by_the_group', 'a_named_user_with_nothing', 'a_named_user_with_less_than_the_group', 'a_target_that_lists_no_attributes'])
def test_an_access_list_the_target_does_not_take_leaves_the_group_what_the_list_gave_it(user, group, other, narrowed, listing, job, tmp_path, capsys, monkeypatch):
	# FAILS: mode 0770, exit 0, and for the folder no line: with a list the group's bits are its mask, so they came out as rights of the group. Without its list an entry is given no more than each of
	# the list's entries had, and on a target that lists no attributes (sshfs, say) a file is
	# narrowed too. The refusal is stood in for, both the restore's own call and cp's; what the list gave stays on an entry whose list was taken
	seed_monitor(job, {'proj/sub/a.txt': 'a', 'proj/plain.txt': 'p'})
	value = access_list(7, user, group, 7, other)
	for rel in ('proj/sub', 'proj/sub/a.txt'):
		try:
			os.setxattr(f'{job.monitor}/{rel}', 'system.posix_acl_access', value)
		except OSError:
			pytest.skip('no access lists here')
		assert stat.S_IMODE(os.lstat(f'{job.monitor}/{rel}').st_mode) == 0o770 | other
	os.chmod(f'{job.monitor}/proj/plain.txt', 0o660)
	run_backup(job)
	write_rule(job)
	setxattr, listxattr, copy_command = os.setxattr, os.listxattr, rv.copy_command

	def refusing(path, name, *args, **kwargs):
		if name == 'system.posix_acl_access':
			raise OSError(errno.ENOTSUP, os.strerror(errno.ENOTSUP), path)
		return setxattr(path, name, *args, **kwargs)

	def copying(source, dest):
		if source.endswith('a.txt'):
			return ['sh', '-c', 'cp --preserve=ownership,timestamps "$1" "$2"; chmod 770 "$2"; echo "cp: preserving permissions for \'$2\': Operation not supported" >&2; exit 1', 'sh', source, dest]
		return copy_command(source, dest)
	out = destination(tmp_path)

	def listing_none(path=None, *args, **kwargs):
		# by its path, or by a handle on it
		if (os.readlink(path) if str(path).startswith('/proc/self/fd/') else str(path)).startswith(out):
			raise OSError(errno.ENOTSUP, os.strerror(errno.ENOTSUP), path)
		return listxattr(path, *args, **kwargs)
	with monkeypatch.context() as patched:
		patched.setattr(os, 'setxattr', refusing)
		patched.setattr(rv, 'copy_command', copying)
		if listing == 'lists_none':
			patched.setattr(os, 'listxattr', listing_none)
		code, stdout, err = restore(tmp_path, capsys, f'{job.monitor}/proj', out, '--version', '0')
	mode = lambda rel: stat.S_IMODE(os.lstat(f'{out}/proj/{rel}').st_mode)
	assert (code, mode('sub'), mode('sub/a.txt'), mode('plain.txt')) == (0, narrowed, narrowed, 0o660), err
	assert f"WARNING proj/sub: restored without all of its metadata: [Errno 95] Operation not supported: '{out}/proj/sub'" in err.splitlines() and 'WARNING proj/sub/a.txt: copied without all of its metadata: ' in err
	# taken, it is given whole
	shutil.rmtree(f'{out}/proj')
	assert restore(tmp_path, capsys, f'{job.monitor}/proj', out, '--version', '0')[0] == 0
	for rel in ('sub', 'sub/a.txt'):
		assert mode(rel) == 0o770 | other and os.getxattr(f'{out}/proj/{rel}', 'system.posix_acl_access') == value


def test_a_copy_that_kept_its_list_and_lost_something_else_keeps_its_mask(job, tmp_path, capsys, monkeypatch):
	# pin: cp says it could not keep the owner or a time; a narrowing of the mode would cut the mask of the list it did keep
	seed_monitor(job, {'proj/a.txt': 'a'})
	value = access_list(7, 7, 0, 7, 0)
	try:
		os.setxattr(f'{job.monitor}/proj/a.txt', 'system.posix_acl_access', value)
	except OSError:
		pytest.skip('no access lists here')
	run_backup(job)
	write_rule(job)
	monkeypatch.setattr(rv, 'copy_command', lambda source, dest: ['sh', '-c', 'cp -a "$1" "$2"; echo "cp: preserving times for \'$2\': Operation not permitted" >&2; exit 1', 'sh', source, dest])
	out = destination(tmp_path)
	code, stdout, err = restore(tmp_path, capsys, f'{job.monitor}/proj', out, '--version', '0')
	assert code == 0 and 'WARNING proj/a.txt: copied without all of its metadata: ' in err, (stdout, err)
	assert stat.S_IMODE(os.lstat(f'{out}/proj/a.txt').st_mode) == 0o770 and os.getxattr(f'{out}/proj/a.txt', 'system.posix_acl_access') == value


def test_a_pool_that_refuses_the_list_does_not_narrow_what_its_disks_took(tmp_path, monkeypatch):
	# FAILS: the folder's part on a disk took the list, then the pool's own call (xattr=nosys) refused it and narrowed the mode through the pool, which cuts the list's mask: named users lose
	# their rights with no line. The one folder stands for a part and for what the pool shows of it
	source, dest = str(tmp_path / 'held'), str(tmp_path / 'made')
	value = access_list(7, 7, 0, 7, 0)
	os.mkdir(source)
	os.mkdir(dest)
	try:
		os.setxattr(source, 'system.posix_acl_access', value)
	except OSError:
		pytest.skip('no access lists here')
	setxattr, asked = os.setxattr, []

	def refusing(path, name, *args, **kwargs):
		if name == 'system.posix_acl_access':
			asked.append(path)
			if len(asked) > 1:
				raise OSError(errno.ENOTSUP, os.strerror(errno.ENOTSUP), path)
		return setxattr(path, name, *args, **kwargs)
	monkeypatch.setattr(os, 'setxattr', refusing)
	report = rv.RestoreReport()
	report.target = dest
	rv.hand_over_folders([(source, dest, 'proj')], report, parts=[dest])
	assert len(asked) == 2 and stat.S_IMODE(os.lstat(dest).st_mode) == 0o770 and os.getxattr(dest, 'system.posix_acl_access') == value and report.warned == 0


# ---- a FIFO, a socket or a device node restored alone

@pytest.mark.parametrize('kind, mode, private', [('fifo', 0o1777, True), ('fifo', 0o1770, True), ('fifo', 0o755, False), ('file', 0o1777, False)])
def test_a_fifo_restored_alone_into_a_shared_folder_is_made_in_a_private_one(kind, mode, private, job, tmp_path, capsys, monkeypatch):
	# FAILS where private: made right in the folder, and given its owner and mode there by its name. A file is held open as it gets them, so it needs none (pin)
	if kind == 'fifo':
		os.mkfifo(f'{job.monitor}/pipe')
		os.chmod(f'{job.monitor}/pipe', 0o640)
	else:
		seed_monitor(job, {'pipe': 'text'})
	run_backup(job)
	write_rule(job)
	out = destination(tmp_path)
	os.chmod(out, mode)
	copy_command, made = rv.copy_command, []

	def copying(source, dest):
		made.append((os.path.relpath(os.path.dirname(dest), out), stat.S_IMODE(os.lstat(os.path.dirname(dest)).st_mode)))
		return copy_command(source, dest)
	monkeypatch.setattr(rv, 'copy_command', copying)
	code, stdout, err = restore(tmp_path, capsys, f'{job.monitor}/pipe', out, '--version', '0')
	assert (code, err) == (0, '') and os.listdir(out) == ['pipe'], (stdout, os.listdir(out))
	[(folder, folder_mode)] = made
	assert (folder != '.', folder_mode) == (private, 0o700 if private else mode), made
	restored, held = os.lstat(f'{out}/pipe'), os.lstat(f'{version_path(job, 0)}/pipe')
	assert (restored.st_mode, restored.st_mtime_ns) == (held.st_mode, held.st_mtime_ns)


def test_a_fifo_whose_place_is_taken_meanwhile_leaves_nothing_beside_it(job, tmp_path, capsys, monkeypatch):
	# pin: as any entry restored alone, and the private folder goes with what was made in it
	os.mkfifo(f'{job.monitor}/pipe')
	run_backup(job)
	write_rule(job)
	out = destination(tmp_path)
	os.chmod(out, 0o1777)
	copy_command = rv.copy_command
	monkeypatch.setattr(rv, 'copy_command', lambda source, dest: (open(f'{out}/pipe', 'w').close(), copy_command(source, dest))[1])
	code, stdout, err = restore(tmp_path, capsys, f'{job.monitor}/pipe', out, '--version', '0')
	assert code == 1 and f'FAILED pipe: {out}/pipe appeared while restoring; left untouched\n' in err and os.listdir(out) == ['pipe'], (stdout, err, os.listdir(out))


# ---- the marker's name in a version

@pytest.mark.parametrize('kind', ['folder', 'symlink'])
def test_a_folder_or_a_link_of_the_markers_name_is_restored(kind, job, tmp_path, capsys):
	# FAILS: left out with all in it, exit 0, as "the marker of a restore under way when this version was taken", which only a file is. At the restore's own top its marker has the place: that one
	# entry fails, and the rest is finished
	name = rv.RESTORE_MARKER_NAME
	seed_monitor(job, {'proj/a.txt': 'a', 'proj/sub/b.txt': 'b'})
	for folder in ('proj', 'proj/sub'):
		if kind == 'folder':
			seed_monitor(job, {f'{folder}/{name}/kept.txt': 'k'})
		else:
			os.symlink('b.txt', f'{job.monitor}/{folder}/{name}')
	run_backup(job)
	write_rule(job)
	out = destination(tmp_path)
	code, stdout, err = restore(tmp_path, capsys, f'{job.monitor}/proj', out, '--version', '0')
	line = f"FAILED proj/{name}: this restore's own marker has that place: restore that entry alone into another folder"
	there = {f'sub/{name}/': None, f'sub/{name}/kept.txt': 'k'} if kind == 'folder' else {f'sub/{name}': ('->', 'b.txt')}
	assert code == 1 and err == line + '\n' and tree(os.path.join(out, 'proj')) == {'a.txt': 'a', 'sub/': None, 'sub/b.txt': 'b', **there}, (stdout, err)
	assert stat.S_IMODE(os.lstat(os.path.join(out, 'proj')).st_mode) == stat.S_IMODE(os.lstat(f'{job.monitor}/proj').st_mode)
	alone = destination(tmp_path, 'alone')
	assert restore(tmp_path, capsys, f'{job.monitor}/proj/{name}', alone, '--version', '0')[0] == 0
	assert tree(alone) == ({f'{name}/': None, f'{name}/kept.txt': 'k'} if kind == 'folder' else {name: ('->', 'b.txt')})
	# --accept hands such a folder over as any other, but for the one whose place the marker has
	target = os.path.join(out, 'proj')
	os.chmod(target, 0o700)
	rv.write_restore_marker(target, job.job_name, 'proj', versions(job)[0], made=True)
	code, stdout, err = restore(tmp_path, capsys, f'{job.monitor}/proj', out, '--version', '0', '--accept')
	left = f'WARNING proj/{name}: something other than a folder is in its place: left as it is\n' if kind == 'folder' else ''
	assert (code, err) == (0, left) and f'gave {3 if kind == "folder" else 2} folders their own metadata' in stdout, (stdout, err)


@pytest.mark.parametrize('kind', ['folder', 'file'])
def test_an_entry_of_the_markers_name_that_cannot_be_looked_at_is_a_failure(kind, job, tmp_path, capsys, monkeypatch):
	# FAILS on 0.56.7: a WARNING that it is the marker of a restore under way when this version was taken, exit 0, with all in it left out. Nobody can tell what it is while it does not read, at the restore's own top either
	name = rv.RESTORE_MARKER_NAME
	seed_monitor(job, {f'proj/{folder}{name}' + '/kept.txt' * (kind == 'folder'): 'k' for folder in ('', 'sub/')})
	run_backup(job)
	write_rule(job)
	held, real = f'{versions(job)[0].path}/proj', os.lstat
	def lstat(path, *args, **kwargs):
		if not isinstance(path, int) and os.fsdecode(path) in (f'{held}/{name}', f'{held}/sub/{name}'):
			raise OSError(errno.EIO, os.strerror(errno.EIO), path)
		return real(path, *args, **kwargs)
	monkeypatch.setattr(os, 'lstat', lstat)
	out = destination(tmp_path)
	for _ in ('a first run', 'the same again'):
		code, stdout, err = restore(tmp_path, capsys, f'{job.monitor}/proj', out, '--version', '0')
		failed = [line for line in err.splitlines() if line.startswith('FAILED ')]
		assert code == 1 and 'WARNING' not in err and len(failed) == 2, (stdout, err)
		for rel, line in zip((f'proj/{name}', f'proj/sub/{name}'), sorted(failed)):
			assert line.startswith(f'FAILED {rel}: unreadable in the vault: ') and 'Input/output error' in line
	monkeypatch.setattr(os, 'lstat', real)
	code, stdout, err = restore(tmp_path, capsys, f'{job.monitor}/proj', out, '--version', '0')
	if kind == 'folder':
		assert code == 1 and err.splitlines() == [f"FAILED proj/{name}: this restore's own marker has that place: restore that entry alone into another folder"], (stdout, err)
		assert open(f'{out}/proj/sub/{name}/kept.txt').read() == 'k'
	else:
		assert code == 0 and err.count('not restored: it is the marker of a restore under way') == 2, (stdout, err)


# ---- a whole job from a version that kept no record of its top folder

def test_a_top_folder_that_nothing_tells_of_is_closed_and_said(tmp_path):
	# FAILS: mode 0755, the version folder's, which is the daemon's own and not the monitored folder's, with no line. In a folder below the top nothing changes
	source, dest = tmp_path / 'held', tmp_path / 'made'
	source.mkdir()
	os.chmod(source, 0o755)
	os.utime(source, ns=(5, 6))
	for top, mode in ((True, 0o700), (False, 0o755)):
		dest.mkdir()
		said = []
		assert rv.restore_folder_meta(str(source), str(dest), top=top, warn=said.append) is None
		st = os.lstat(dest)
		assert (stat.S_IMODE(st.st_mode), st.st_mtime_ns) == (mode, 6)
		assert said == (["its version has no record of the monitored folder that this user can read; it gets the version folder's own owner and times, and is closed to other users (mode 0700), "
			'which chown and chmod change'] if top else [])
		dest.rmdir()


def test_a_top_folder_that_nothing_tells_of_gets_none_of_the_version_folders_attributes(tmp_path):
	# FAILS: it got them all, the access list too. They are the vault's own, and nothing tells which the monitored folder had. In a folder below the top nothing changes
	source, dest = str(tmp_path / 'held'), str(tmp_path / 'made')
	os.mkdir(source)
	try:
		os.setxattr(source, rv.ACCESS_LIST, access_list(7, 5, 5, 5, 5))
	except OSError:
		pytest.skip('no access lists here')
	os.setxattr(source, 'user.of', b'the vault')
	for top, mode in ((True, 0o700), (False, 0o755)):
		os.mkdir(dest)
		own = os.listxattr(dest)
		assert rv.restore_folder_meta(source, dest, top=top, warn=lambda why: None) is None
		assert (sorted(os.listxattr(dest)), stat.S_IMODE(os.lstat(dest).st_mode)) == (sorted(own if top else os.listxattr(source)), mode)
		os.rmdir(dest)


# ---- a restore in place, and what stands at its place

def test_in_place_a_marker_that_does_not_count_goes_aside_with_its_folder(job, tmp_path, capsys):
	# FAILS: exit 2, "holds a restore marker, but other users can write to the folder ... or move it out of the way", which is what --in-place was asked to do. For a destination, and with --accept,
	# it is refused as before
	seed_monitor(job, {'proj/a.txt': 'v0'})
	run_backup(job)
	write_rule(job)
	target = f'{job.monitor}/proj'
	write(job, f'proj/{rv.RESTORE_MARKER_NAME}', 'no marker')
	for argv in (('--in-place', '--accept'), (os.path.dirname(target),)):
		code, stdout, err = restore(tmp_path, capsys, target, *argv, '--version', '0')
		assert (code, stdout) == (rv.EXIT_USAGE, '') and 'cannot be read as a restore marker' in err, err
	code, stdout, err = restore(tmp_path, capsys, target, '--in-place', '--version', '0')
	[aside] = asides(job.monitor, 'proj')
	assert (code, err) == (0, '') and tree(target) == {'a.txt': 'v0'}, stdout
	assert tree(f'{job.monitor}/{aside}') == {'a.txt': 'v0', rv.RESTORE_MARKER_NAME: 'no marker'}


@pytest.mark.parametrize('leads', ['to_the_folder_above_the_vault', 'into_the_vault', 'to_the_root'])
def test_in_place_a_link_is_moved_aside_wherever_it_leads(leads, job, tmp_path, capsys):
	# FAILS: exit 2, "holds the vault" or "is inside the vault": the link alone goes aside
	seed_monitor(job, {'media/a.txt': 'a'})
	run_backup(job)
	write_rule(job)
	path = f'{job.monitor}/media'
	shutil.rmtree(path)
	text = {'to_the_folder_above_the_vault': os.path.dirname(job.vault), 'into_the_vault': f'{version_path(job, 0)}/media', 'to_the_root': '/'}[leads]
	os.symlink(text, path)
	code, stdout, err = restore(tmp_path, capsys, path, '--in-place', '--version', '0')
	[aside] = asides(job.monitor, 'media')
	assert (code, err) == (0, '') and os.readlink(f'{job.monitor}/{aside}') == text and tree(path) == {'a.txt': 'a'}, stdout


def test_in_place_never_moves_the_jobs_folder_in_the_vault_aside(job, tmp_path, capsys):
	# FAILS: the folder goes aside with the versions in it, "Restored 0 entries", and its place is empty: the job's folder in the vault is a link into it
	seed_monitor(job, {'media/a.txt': 'a'})
	run_backup(job)
	write_rule(job)
	kept = f'{job.monitor}/media/kept'
	os.rename(job.job_vault, kept)
	os.symlink(kept, job.job_vault)
	names = lambda: sorted(os.path.join(folder, name) for folder, folders, files in os.walk(job.monitor) for name in folders + files)
	before = names()
	code, stdout, err = restore(tmp_path, capsys, f'{job.monitor}/media', '--in-place', '--version', '0')
	assert (code, stdout) == (rv.EXIT_USAGE, '') and f'Not restoring in place: {job.monitor}/media holds the vault {os.path.realpath(kept)}; restore into a folder instead\n' == err, err
	assert names() == before
	code, stdout, err = restore(tmp_path, capsys, f'{job.monitor}/media', f'{job.monitor}/media/kept', '--version', '0')
	assert (code, stdout) == (rv.EXIT_USAGE, '') and f'is inside the vault {os.path.realpath(kept)}: restore somewhere else' in err, err


def test_in_place_never_moves_aside_the_link_the_vault_is_reached_by(job, tmp_path, capsys):
	# FAILS: the folder goes aside with the link in it that the Vault Path goes through: "Restored 0 entries", its place is empty, and the Vault Path leads nowhere
	seed_monitor(job, {'media/a.txt': 'a'})
	run_backup(job)
	os.symlink(job.vault, f'{job.monitor}/media/backups')
	job = job._replace(vault=f'{job.monitor}/media/backups')
	write_rule(job)
	code, stdout, err = restore(tmp_path, capsys, f'{job.monitor}/media', '--in-place', '--version', '0')
	assert (code, stdout) == (rv.EXIT_USAGE, '') and f'Not restoring in place: {job.monitor}/media holds the vault {job.vault}; restore into a folder instead\n' == err, (stdout, err)
	assert tree(f'{job.monitor}/media') == {'a.txt': 'a', 'backups': ('->', os.path.realpath(job.vault))}


# ---- output that cannot be written

def run_for_real(argv, out, err, **env):
	'''The program run as a process, stdout and stderr each: 'seen' (read back), 'full' (a full disk), 'gone' (a pipe whose reader ended), 'closed' (no descriptor), or for err 'stdout' (the same).'''
	command = [sys.executable, rv.__file__, *argv]
	if out == 'closed':
		command = ['bash', '-c', 'exec "$@" >&- 2>&-', 'bash', *command]
	reader, gone = os.pipe()
	os.close(reader)
	try:
		with open('/dev/full', 'w') as full:
			ends = {'seen': subprocess.PIPE, 'full': full, 'gone': gone, 'closed': None, 'stdout': subprocess.STDOUT}
			return subprocess.run(command, stdout=ends[out], stderr=ends[err], env={**os.environ, **env}, timeout=120)
	finally:
		os.close(gone)


def restoring(job, tmp_path, *argv):
	return ['restore', *argv, '--version', '0', '--rule', str(tmp_path / 'rule.tsv'), '--state_dir', str(tmp_path / 'state')]


@pytest.mark.parametrize('out, err', [('full', 'stdout'), ('gone', 'stdout'), ('full', 'seen'), ('seen', 'full'), ('closed', 'closed'), ('gone', 'seen')],
	ids=['both_on_a_full_disk', 'both_down_a_pipe_that_ended', 'stdout_on_a_full_disk', 'stderr_on_a_full_disk', 'both_closed', 'stdout_down_a_pipe_that_ended'])
@pytest.mark.parametrize('form', ['in_place', 'into_a_folder'])
def test_a_restore_whose_output_cannot_be_written_is_finished(form, out, err, job, tmp_path):
	# FAILS [both on a full disk, both down a pipe]: exit 120, in place once the live folder was moved aside: its place is empty, nothing was restored, and nothing says where it went
	wanted = twenty_files(job)
	where = destination(tmp_path) if form == 'into_a_folder' else '--in-place'
	ran = run_for_real(restoring(job, tmp_path, f'{job.monitor}/proj', where), out, err)
	place = f'{job.monitor}/proj' if form == 'in_place' else os.path.join(where, 'proj')
	assert ran.returncode == 0 and tree(place) == wanted, ran
	if err == 'seen':
		# what stdout does not take is not lost
		said = ran.stderr.decode()
		assert f'Restored 21 entries' in said and (form == 'into_a_folder' or f'Moved {place} aside to ' in said), said


@pytest.mark.parametrize('err', ['full', 'gone'])
def test_a_history_whose_stderr_takes_nothing_shows_it_all_and_exits_as_it_would(err, job, tmp_path):
	# FAILS: exit 120, as the warning, which goes to stderr, raises. the warning is the daemon's refusal of the vault, kept in the job's status record
	twenty_files(job)
	write_state(tmp_path, f'job-{job.job_name}.json', job_record(job, vault_refusal={'reason': 'the scan says no', 'time': time.time() - 60}))
	argv = ['history', f'{job.monitor}/proj/', '--rule', str(tmp_path / 'rule.tsv'), '--state_dir', str(tmp_path / 'state')]
	ran = run_for_real(argv, 'seen', 'seen')
	assert ran.returncode == 1 and b'the scan says no' in ran.stderr and b'V0' in ran.stdout, ran
	silent = run_for_real(argv, 'seen', err)
	assert (silent.returncode, silent.stdout) == (1, ran.stdout), silent


@pytest.mark.parametrize('out, err', [('full', 'stdout'), ('gone', 'stdout'), ('seen', 'full')], ids=['both_full', 'both_gone', 'stderr_full'])
def test_a_restore_from_a_version_about_to_go_with_no_stderr_is_finished(out, err, job, tmp_path):
	# FAILS: exit 120 at the warning about Keep N Versions, before anything was restored
	for number in range(4):
		seed_monitor(job, {'proj/a.txt': f'v{number}'})
		backup(job, *([('proj/a.txt', 'modify')] if number else []))
	write_rule(job, keep_n_versions='3')
	write_state(tmp_path, 'daemon.json', daemon_record(job))
	write_state(tmp_path, f'job-{job.job_name}.json', job_record(job, state='running'))
	ran = run_for_real(['restore', f'{job.monitor}/proj', '--in-place', '--version', '1', '--rule', str(tmp_path / 'rule.tsv'), '--state_dir', str(tmp_path / 'state')], out, err)
	assert ran.returncode == 0 and tree(f'{job.monitor}/proj') == {'a.txt': 'v1'}, ran


def test_a_name_that_the_outputs_encoding_lacks_ends_nothing(job, tmp_path):
	# FAILS: a traceback at the line that says where the folder went, once it was moved aside: nothing is restored
	seed_monitor(job, {'名/a.txt': 'v0'})
	run_backup(job)
	write_rule(job)
	ran = run_for_real(restoring(job, tmp_path, f'{job.monitor}/名', '--in-place'), 'seen', 'seen', PYTHONIOENCODING='iso-8859-1:strict')
	assert ran.returncode == 0 and tree(f'{job.monitor}/名') == {'a.txt': 'v0'}, ran
	assert f'Moved {job.monitor}/\\u540d aside to ' in ran.stdout.decode('latin-1'), ran


@pytest.mark.parametrize('stream', ['stdout', 'stderr'])
def test_a_restore_with_an_output_closed_is_finished(stream, job, tmp_path, monkeypatch):
	# FAILS [stderr] (2>&-): it ends at its first look at the progress, AttributeError, the target private with part of its files
	files = twenty_files(job)
	out = destination(tmp_path)
	monkeypatch.setattr(sys, stream, None)
	assert rv.run_command(['restore', f'{job.monitor}/proj', out, '--version', '0', '--rule', str(tmp_path / 'rule.tsv'), '--state_dir', str(tmp_path / 'state')]) == 0
	assert tree(os.path.join(out, 'proj')) == files
