'''
Round 0.56.4: a restore onto a mergerfs pool puts each copy in place by a hard link, which replaces nothing, and looks at the pool before a batch goes in place, not
after it. So a disk of the pool that is mounted back, or added, while a restore copies keeps what it holds at the restored names: a rename through the pool deleted it
there. And what else changed with the link: a target without hard links, a kill between the link and the removal of the copy's own name, two names that differ in
case alone, a folder that appears at a restored file's name.
'''
import contextlib
import errno
import json
import os
import pathlib
import shutil
import signal
import stat
import subprocess
import sys
import time

import pytest

import reverberator as rv
from tests.harness import run_backup, seed_monitor, wait_until, write_fstab, write_rule, write_tree
from tests.scratch_images import LoopImage, missing, needs_ext4, nfs_mount, nfs_serves, SambaShare, SCRATCH, ScratchTmpfs, SFTP_SERVER, sshfs_mount
from tests.test_pool_writer import MERGERFS_OPTIONS, needs_mergerfs
from tests.test_privileged import E1_PROBE_FILESYSTEMS, loop_filesystem
from tests.test_restore import a_file_to_restore_alone, another_users, placed_by, turned_reason
from tests.test_restore_sync import VAULT_PROBLEM, _fast, a_disk_joins, at_the_copy, destination, filesystem_line, marker_of, off_the_root, pooled, restore, unmounted_line  # noqa: F401

# fifteen files, so at least three batches of four; which files are in which batch is the order the filesystem lists them in
TREE = {**{f'proj/f{n:02}.txt': f'v0-{n}' for n in range(12)}, 'proj/docs/conf.txt': 'v0-conf', 'proj/docs/new.txt': 'v0-new', 'proj/sub/deep/x.txt': 'v0-x'}
BATCH = 4
FIFO = object()
# what the disk that comes back holds at the restore's folder: {path: a file's text, None a folder, ('->', text) a link, FIFO}; elsewhere is a folder off the pool
HOLDS = {
	'newer_files': lambda elsewhere: {**{f'f{n:02}.txt': f'newer-{n}' for n in range(12)}, 'docs/conf.txt': 'newer-conf', 'sub/deep/x.txt': 'newer-x', 'mine.txt': 'its own'},
	'folders_at_the_files_names': lambda elsewhere: {f'f{n:02}.txt/mine.txt': 'a folder of its own' for n in range(12)},
	'links_at_the_files_names': lambda elsewhere: {f'f{n:02}.txt': ('->', 'elsewhere') for n in range(12)},
	'fifos_at_the_files_names': lambda elsewhere: {f'f{n:02}.txt': FIFO for n in range(12)},
	'files_at_the_folders_names': lambda elsewhere: {'docs': 'a file of its own', 'sub': 'another'},
	'a_link_at_a_folders_name': lambda elsewhere: {'docs': ('->', elsewhere)},
}


def shot(top):
	'''{path below top: a file's text, '-> ' and a link's text, 'folder' or 'fifo'} of all below top, no link followed.'''
	found = {}
	for at, folders, names in os.walk(top):
		for name in folders + names:
			path = os.path.join(at, name)
			mode = os.lstat(path).st_mode
			if stat.S_ISREG(mode):
				with open(path, encoding='utf-8') as f:
					found[os.path.relpath(path, top)] = f.read()
			else:
				found[os.path.relpath(path, top)] = '-> ' + os.readlink(path) if stat.S_ISLNK(mode) else 'folder' if stat.S_ISDIR(mode) else 'fifo'
	return found


def put(top, things):
	'''things, as HOLDS gives them, made below top.'''
	for rel, what in things.items():
		path = os.path.join(top, rel)
		os.makedirs(os.path.dirname(path) if what is not None else path, exist_ok=True)
		if what is FIFO:
			os.mkfifo(path)
		elif isinstance(what, tuple):
			os.symlink(what[1], path)
		elif what is not None:
			with open(path, 'w', encoding='utf-8') as f:
				f.write(what)
	for at, _, _ in os.walk(top):
		os.chmod(at, 0o755)


def failed_lines(stdout):
	return [line for line in stdout.splitlines() if line.startswith('FAILED')]


def partials(top):
	return [rel for rel in shot(top) if rel.endswith(rv.PARTIAL_COPY_SUFFIX)]


class DiskBack:
	'''
	A disk of a pool of folders (branch, a folder of a disk that is out), holding things; back() mounts it again, and the pool's folder, which holds what
	the pool shows, shows it: over what is there where the disk is listed first, else where nothing is. What mergerfs 2.42.0 does on that disk is stood in, as
	read from its source: a rename through the pool deletes the new name on each disk that does not hold the old one (fuse_rename.cpp), an unlink takes the name
	off every disk, a link changes no disk but the old name's (fuse_link.cpp).
	'''
	def __init__(self, monkeypatch, pool, branch, things, first):
		self.pool, self.branch, self.first, self.shown, self.is_back = os.path.realpath(pool), branch, first, [], False
		self.real = {name: getattr(os, name) for name in ('rename', 'replace', 'unlink', 'remove', 'mkdir')}
		self.rmtree = shutil.rmtree
		put(branch, things)
		self.away = branch + '.away'
		os.rename(branch, self.away)
		self.holds = shot(self.away)
		for name in ('rename', 'replace'):
			monkeypatch.setattr(os, name, self.renaming(name))
		for name in ('unlink', 'remove'):
			monkeypatch.setattr(os, name, self.unlinking(name))
		monkeypatch.setattr(shutil, 'rmtree', self.removing)

	def on_disk(self, path):
		'''path's place on the disk that is back; None for one off the pool, or while the disk is out.'''
		path = '' if isinstance(path, int) else os.fsdecode(path)
		return os.path.join(self.branch, os.path.relpath(path, self.pool)) if self.is_back and path.startswith(self.pool + '/') else None

	def deleted(self, place):
		with contextlib.suppress(OSError):
			(os.rmdir if os.path.isdir(place) and not os.path.islink(place) else self.real['remove'])(place)

	def renaming(self, name):
		def call(src, dst, **kwargs):
			self.real[name](src, dst, **kwargs)
			if not kwargs and self.on_disk(dst) is not None:
				self.deleted(self.on_disk(dst))
		return call

	def unlinking(self, name):
		def call(path, **kwargs):
			self.real[name](path, **kwargs)
			if not kwargs and self.on_disk(path) is not None:
				self.deleted(self.on_disk(path))
		return call

	def removing(self, path, *args, **kwargs):
		self.rmtree(path, *args, **kwargs)
		if self.on_disk(path) is not None:
			self.rmtree(self.on_disk(path), ignore_errors=True)

	def back(self):
		self.real['rename'](self.away, self.branch)
		self.is_back = True
		for at, folders, names in os.walk(self.branch):
			for name in folders + names:
				held = os.path.join(at, name)
				shown = os.path.join(self.pool, os.path.relpath(held, self.branch))
				folder = os.path.dirname(shown)
				if os.path.realpath(folder) != folder or not os.path.isdir(folder):
					# below a link or a file that the pool shows
					continue
				real_folder = os.path.isdir(held) and not os.path.islink(held)
				if os.path.lexists(shown):
					if not self.first or (real_folder and os.path.isdir(shown)):
						continue
					# another disk's, which this one's covers
					self.real['rename'](shown, os.path.join(os.path.dirname(self.pool), f'covered-{len(self.shown)}'))
				if real_folder:
					self.real['mkdir'](shown)
					shutil.copystat(held, shown)
				elif stat.S_ISFIFO(os.lstat(held).st_mode):
					os.mkfifo(shown)
				else:
					shutil.copy2(held, shown, follow_symlinks=False)
				self.shown.append(shown)

	def moved_away(self, target):
		'''What the refusal of a run again says to do: what the disk holds at target moved away there, and so gone from the pool.'''
		place = os.path.join(self.branch, os.path.relpath(target, self.pool))
		os.makedirs(self.branch + '.moved')
		for name in os.listdir(place):
			self.real['rename'](os.path.join(place, name), os.path.join(self.branch + '.moved', name))
		for path in reversed(self.shown):
			if os.path.lexists(path) and path.startswith(target + '/'):
				if not os.path.isdir(path) or os.path.islink(path):
					self.real['unlink'](path)
				elif not os.listdir(path):
					os.rmdir(path)


def backed_up_tree(job):
	seed_monitor(job, TREE)
	run_backup(job)
	write_rule(job)


def a_pool_with_a_disk_out(form, job, tmp_path, fake_pool, other, first=False):
	'''
	proj restored into a folder of a pool of two folders of disks, or the whole job into its monitored folder, a pool's own root by then, emptied: (what is
	restored, the arguments, the target, the pool, the branch of the second disk, which is listed first with first).
	'''
	if form == 'a_destination':
		out, branches = pooled(tmp_path, fake_pool, {'one': ['one'], 'two': ['two']}, other)
		pool = os.path.dirname(out)
		what, argv, target = f'{job.monitor}/proj', (out, '--version', '0'), os.path.join(out, 'proj')
	else:
		pool = os.path.realpath(job.monitor)
		branches = {name: os.path.join(fake_pool.add_mount(mount), name) for name, mount in (('one', str(tmp_path / 'disks' / 'one')), ('two', os.path.join(other, 'two')))}
		fake_pool.add(job.monitor, list(branches.values()), fstype=None)
		shutil.rmtree(os.path.join(pool, 'proj'))
		what, argv, target = job.monitor, ('--in-place', '--version', '0', '--yes'), pool
	if first:
		fake_pool.pools[os.path.realpath(pool)].reverse()
	return what, argv, target, pool, branches['two']


def cut_after_two_batches(tmp_path, capsys, monkeypatch, target, what, argv):
	'''A run of the restore with the disk out, that ends once two batches are in place, its marker left as a power cut leaves it: the run again copies everything again.'''
	copy, copied = rv.cp_af_copy_path, []

	def stopping(*args, **kwargs):
		copied.append(True)
		if len(copied) == 2 * BATCH + 1:
			rv.RESTORE_STOP.set()
		return copy(*args, **kwargs)
	with monkeypatch.context() as patched:
		patched.setattr(rv, 'cp_af_copy_path', stopping)
		assert restore(tmp_path, capsys, what, *argv)[0] == rv.EXIT_COMMAND_FAILED
	record = marker_of(target)
	with open(os.path.join(target, rv.RESTORE_MARKER_NAME), 'w', encoding='utf-8') as f:
		json.dump({**record, 'unsynced': True}, f)
	assert len([rel for rel in shot(target) if rel.endswith('.txt')]) == 2 * BATCH


def joined_line(rel, disk):
	return f'FAILED {rel}: the disk {disk} joined the pool while the restore ran: this run put no file on it'


@pytest.mark.unit
@pytest.mark.parametrize('listed', ['listed_last', 'listed_first'])
@pytest.mark.parametrize('holds', HOLDS)
@pytest.mark.parametrize('run', ['first', 'again'])
@pytest.mark.parametrize('form', ['a_destination', 'the_whole_job'])
def test_a_disk_mounted_back_while_a_restore_copies_keeps_what_it_holds(form, run, holds, listed, job, tmp_path, capsys, monkeypatch, fake_pool, other_filesystem):
	# FAILS on 0.56.3. The look before the next batch goes in place finds the disk and stops there: nothing the disk holds is changed, nor what a link on it leads
	# to, and the way out the run again prints ends with everything restored
	backed_up_tree(job)
	elsewhere = tmp_path / 'elsewhere'
	write_tree(str(elsewhere), {'conf.txt': 'the one there', 'other': 'x'})
	what, argv, target, pool, branch = a_pool_with_a_disk_out(form, job, tmp_path, fake_pool, other_filesystem, listed == 'listed_first')
	below = 'out/proj' if form == 'a_destination' else 'proj'
	disk = DiskBack(monkeypatch, pool, branch, {os.path.join(below, rel): thing for rel, thing in HOLDS[holds](str(elsewhere)).items()}, listed == 'listed_first')
	monkeypatch.setattr(rv, 'RESTORE_COPY_BATCH', BATCH)
	if run == 'again':
		cut_after_two_batches(tmp_path, capsys, monkeypatch, target, what, argv)
	copy, copied = rv.cp_af_copy_path, []

	def coming(*args, **kwargs):
		copied.append(True)
		if len(copied) == 2:
			disk.back()
		return copy(*args, **kwargs)
	with monkeypatch.context() as patched:
		patched.setattr(rv, 'cp_af_copy_path', coming)
		code, stdout, err = restore(tmp_path, capsys, what, *argv)
	assert disk.is_back and code == rv.EXIT_COMMAND_FAILED, stdout
	assert shot(branch) == disk.holds
	assert shot(str(elsewhere)) == {'conf.txt': 'the one there', 'other': 'x'}
	assert len(copied) < 2 * BATCH and partials(target) == []
	assert failed_lines(stdout)[-1] == joined_line('proj' if form == 'a_destination' else '.', branch)
	code, stdout, err = restore(tmp_path, capsys, what, *argv)
	assert code == rv.EXIT_COMMAND_FAILED and f'{os.path.normpath(os.path.join(branch, os.path.relpath(target, pool)))}, what {target} is on a disk of its pool, holds something' in err, err
	assert shot(branch) == disk.holds
	disk.moved_away(target)
	code, stdout, err = restore(tmp_path, capsys, what, *argv)
	assert (code, failed_lines(stdout)) == (0, []), stdout + err
	assert shot(target) == shot(os.path.join(rv.list_versions(job.job_vault)[0].path, 'proj' if form == 'a_destination' else ''))


@pytest.mark.unit
@pytest.mark.parametrize('links', ['hard_links', 'no_hard_links'])
def test_a_disk_mounted_back_right_before_a_first_runs_batch_goes_in_place_keeps_what_it_holds(links, job, tmp_path, capsys, monkeypatch, fake_pool, other_filesystem):
	# FAILS: 0.56.3 renames the batch into place, deleting the names on the disk. The disk comes back after the look: only the link itself, or where the disks
	# have no hard links the look at each name before its rename, keeps its files. Each name taken is a failure of that entry, and the next look stops the restore
	# for the disk
	backed_up_tree(job)
	what, argv, target, pool, branch = a_pool_with_a_disk_out('a_destination', job, tmp_path, fake_pool, other_filesystem)
	disk = DiskBack(monkeypatch, pool, branch, {os.path.join('out/proj', rel): thing for rel, thing in HOLDS['newer_files'](None).items()}, False)
	monkeypatch.setattr(rv, 'RESTORE_COPY_BATCH', BATCH)
	if links == 'no_hard_links':
		def link(src, dst, **kwargs):
			raise OSError(errno.EPERM, os.strerror(errno.EPERM), dst)
		monkeypatch.setattr(os, 'link', link)
	finish = rv.finish_restore_copies

	def finishing(pending, *rest):
		if pending and not disk.is_back:
			disk.back()
		return finish(pending, *rest)
	monkeypatch.setattr(rv, 'finish_restore_copies', finishing)
	code, stdout, err = restore(tmp_path, capsys, what, *argv)
	assert disk.is_back and code == rv.EXIT_COMMAND_FAILED, stdout
	assert shot(branch) == disk.holds
	*taken, last = failed_lines(stdout)
	assert last == joined_line('proj', branch)
	assert taken and all(line.endswith('appeared while restoring; left untouched; restore that entry alone into another folder') for line in taken), stdout
	assert partials(target) == [] and 'recopy' not in marker_of(target)


@pytest.mark.unit
@pytest.mark.parametrize('goes', ['taken_out', 'unmounted'])
@pytest.mark.parametrize('batch', ['the_first', 'the_last'])
def test_a_disk_that_joins_while_a_batch_is_copied_and_goes_once_it_is_in_place_fails_the_restore(batch, goes, job, tmp_path, capsys, monkeypatch, fake_pool, other_filesystem):
	# FAILS: 0.56.3 says done, exit 0, with four files missing: a disk joins the pool as a batch is copied, the pool puts the batch on it, and it is gone again
	# right after the batch went in place, before the look that came then. Now the look comes first, and no copy goes in place on such a disk
	seed_monitor(job, {f'proj/f{n}.txt': f'v0-{n}' for n in range(2 * BATCH)})
	run_backup(job)
	write_rule(job)
	out, _ = pooled(tmp_path, fake_pool, {'one': ['one']})
	monkeypatch.setattr(rv, 'RESTORE_COPY_BATCH', BATCH)
	copy, finish, copied, joined, gone = rv.cp_af_copy_path, rv.finish_restore_copies, [], [], []

	def copying(*args, **kwargs):
		copied.append(True)
		if len(copied) == (1 if batch == 'the_first' else BATCH + 1):
			joined.append(a_disk_joins(fake_pool, tmp_path, other_filesystem))
		return copy(*args, **kwargs)

	def finishing(pending, *rest):
		landed = [each.dest_path for each in pending]
		finish(pending, *rest)
		if joined and landed and not gone:
			gone.append(True)
			fake_pool.leave(str(tmp_path / 'pool'), joined[0][1])
			if goes == 'unmounted':
				fake_pool.drop(joined[0][0])
				shutil.rmtree(joined[0][1])
			for path in landed:
				os.unlink(path)
	monkeypatch.setattr(rv, 'cp_af_copy_path', copying)
	monkeypatch.setattr(rv, 'finish_restore_copies', finishing)
	code, stdout, err = restore(tmp_path, capsys, f'{job.monitor}/proj', out, '--version', '0')
	assert joined and code == rv.EXIT_COMMAND_FAILED, stdout
	assert failed_lines(stdout) == [joined_line('proj', joined[0][1])] and not gone
	# the batch before is in place, and nothing of this one
	assert len(set(shot(os.path.join(out, 'proj'))) - {rv.RESTORE_MARKER_NAME}) == (BATCH if batch == 'the_last' else 0)


def elsewhere_of(tmp_path):
	'''A folder that a restore must leave as it is: its folder deep and its file.'''
	top = tmp_path / 'elsewhere'
	write_tree(str(top), {'conf.txt': 'the one there', 'deep/kept': 'x'})
	os.chmod(top / 'deep', 0o755)
	return str(top)


def told(top):
	'''What top holds, with each entry's mode.'''
	return {rel: (what, stat.S_IMODE(os.lstat(os.path.join(top, rel)).st_mode)) for rel, what in shot(top).items()}


def a_disk_back_at_the_second_copy(monkeypatch, disk):
	'''The disk comes back as the restore's second copy starts; the list returned counts the copies begun.'''
	copy, copied = rv.cp_af_copy_path, []

	def coming(*args, **kwargs):
		copied.append(True)
		if len(copied) == 2:
			disk.back()
		return copy(*args, **kwargs)
	monkeypatch.setattr(rv, 'cp_af_copy_path', coming)
	return copied


@pytest.mark.unit
@pytest.mark.parametrize('run', ['first', 'again'])
def test_a_folder_of_a_pool_put_back_on_a_disk_the_pool_has_keeps_what_it_holds(run, job, tmp_path, capsys, monkeypatch, fake_pool):
	# FAILS on a draft of round 0.56.4, which goes on past it: [again] the version's files take the place of those of their names that the folder held, exit 0, nothing said. The pool
	# lists two folders of one disk, and one of them is not there as the restore begins: put back while it copies, it stops the restore as another disk would
	backed_up_tree(job)
	what, argv, target, pool, branch = a_pool_with_a_disk_out('a_destination', job, tmp_path, fake_pool, None)
	disk = DiskBack(monkeypatch, pool, branch, {os.path.join('out/proj', rel): thing for rel, thing in HOLDS['newer_files'](None).items()}, False)
	monkeypatch.setattr(rv, 'RESTORE_COPY_BATCH', BATCH)
	if run == 'again':
		cut_after_two_batches(tmp_path, capsys, monkeypatch, target, what, argv)
	copied = a_disk_back_at_the_second_copy(monkeypatch, disk)
	code, stdout, err = restore(tmp_path, capsys, what, *argv)
	assert disk.is_back and code == rv.EXIT_COMMAND_FAILED, stdout
	assert shot(branch) == disk.holds and partials(target) == [] and len(copied) == BATCH
	assert failed_lines(stdout) == [joined_line('proj', branch)]


@pytest.mark.unit
@pytest.mark.parametrize('how', ['its_place_not_there', 'its_place_gone_as_it_is_asked', 'a_link_to_a_known_filesystem', 'added_to_the_list'])
def test_a_disk_that_comes_while_a_restore_copies_stops_it_whatever_its_place_is(how, job, tmp_path, capsys, monkeypatch, fake_pool, other_filesystem):
	# FAILS on two drafts of round 0.56.4. A disk that was not there as the restore began, or not in the pool's list, stops it at the next look, which
	# asks for the disk's own folder alone: the folder elsewhere keeps its files and modes, though the disk is listed first and so the pool shows what it holds; the one line names
	# that disk, and the same restore again is what the summary says to run
	seed_monitor(job, TREE)
	os.chmod(os.path.join(job.monitor, 'proj', 'sub', 'deep'), 0o701)
	run_backup(job)
	write_rule(job)
	what, argv, target, pool, branch = a_pool_with_a_disk_out('a_destination', job, tmp_path, fake_pool, other_filesystem, True)
	listed = fake_pool.pools[os.path.realpath(pool)]
	# the other disk's part of the target, which the stand-in keeps in the pool's view alone: the sync looks for it on that disk
	os.makedirs(os.path.join(listed[1], 'out', 'proj'), 0o700)
	elsewhere = elsewhere_of(pathlib.Path(pool, 'home') if how == 'added_to_the_list' else tmp_path)
	if how != 'its_place_not_there':
		# folders of the version's names
		for folder in ('docs', 'sub', 'sub/deep'):
			os.makedirs(os.path.join(elsewhere, folder))
			os.chmod(os.path.join(elsewhere, folder), 0o755)
	disk = DiskBack(monkeypatch, pool, branch, {'out/proj/sub' if how == 'its_place_not_there' else 'out/proj': ('->', elsewhere)}, True)
	monkeypatch.setattr(rv, 'RESTORE_COPY_BATCH', BATCH)
	copied = a_disk_back_at_the_second_copy(monkeypatch, disk)
	place = os.path.join(branch, 'out', 'proj')
	if how == 'added_to_the_list':
		back = disk.back
		listed.remove(branch)
		disk.back = lambda: (back(), listed.insert(0, branch))
	elif how == 'its_place_gone_as_it_is_asked':
		identity = rv.place_identity

		def asking(where):
			if disk.is_back and where == place:
				raise FileNotFoundError(errno.ENOENT, os.strerror(errno.ENOENT), where)
			return identity(where)
		monkeypatch.setattr(rv, 'place_identity', asking)
	elif how == 'its_place_not_there':
		look, hidden = rv.restore_look, os.path.join(branch, 'out', '.moved')

		def looking(*args):
			if not disk.is_back:
				return look(*args)
			disk.real['rename'](place, hidden)
			try:
				return look(*args)
			finally:
				disk.real['rename'](hidden, place)
		monkeypatch.setattr(rv, 'restore_look', looking)
	before = told(elsewhere)
	code, stdout, err = restore(tmp_path, capsys, what, *argv)
	assert disk.is_back and code == rv.EXIT_COMMAND_FAILED, stdout
	# stopped at the look before the first batch went in place, not only by the sync at the end. partials(target) is of what the pool shows at the target by then,
	# which the disk's own entry covers but in its_place_not_there
	assert told(elsewhere) == before and partials(target) == [] and len(copied) == BATCH
	*taken, last = failed_lines(stdout)
	assert last == joined_line('proj', branch), stdout
	assert taken == [] or how == 'its_place_not_there' and all('proj/sub' in line and 'a symlink is in its place, which is not followed' in line for line in taken), stdout
	assert stdout.splitlines()[-1].startswith('The restore stopped before it finished: run the same restore again to go on.')


@pytest.mark.unit
@pytest.mark.parametrize('when', ['before_the_first_folder', 'among_the_folders'])
def test_a_disk_mounted_back_as_the_folders_get_their_owners_stops_the_hand_over(when, job, tmp_path, capsys, monkeypatch, fake_pool, other_filesystem):
	# FAILS on a draft of round 0.56.4: the hand-over's looks read no pool list. Now the look before the next folder finds the disk and stops there, the marker kept, nothing in
	# the folder off the pool changed, and the way out printed ends with everything handed over
	seed_monitor(job, TREE)
	os.chmod(os.path.join(job.monitor, 'proj', 'sub', 'deep'), 0o701)
	run_backup(job)
	write_rule(job)
	elsewhere = elsewhere_of(tmp_path)
	what, argv, target, pool, branch = a_pool_with_a_disk_out('a_destination', job, tmp_path, fake_pool, other_filesystem)
	disk = DiskBack(monkeypatch, pool, branch, {'out/proj/sub': ('->', elsewhere)}, False)
	monkeypatch.setattr(rv, 'RESTORE_COPY_BATCH', 1)
	if when == 'before_the_first_folder':
		hand = rv.hand_over_folders

		def handing(*args, **kwargs):
			if not disk.is_back:
				disk.back()
			return hand(*args, **kwargs)
		monkeypatch.setattr(rv, 'hand_over_folders', handing)
	else:
		meta = rv.restore_folder_meta

		def setting(source, dest, *args, **kwargs):
			done = meta(source, dest, *args, **kwargs)
			# after the first folder's last call, the one through the pool
			if not disk.is_back and dest.startswith(pool + '/'):
				disk.back()
			return done
		monkeypatch.setattr(rv, 'restore_folder_meta', setting)
	before = told(elsewhere)
	code, stdout, err = restore(tmp_path, capsys, what, *argv)
	assert disk.is_back and code == rv.EXIT_COMMAND_FAILED, stdout
	assert told(elsewhere) == before
	assert failed_lines(stdout) == [joined_line('proj', branch)] and os.path.lexists(os.path.join(target, rv.RESTORE_MARKER_NAME))
	way = ('run the same restore again to retry them, or again with --accept' if when == 'before_the_first_folder' else
		f'Once what the FAILED line names is put right (a disk that joined may stay, if it holds nothing at {target}), run the same restore again with --accept to finish it.')
	assert way in stdout, stdout
	code, stdout, err = restore(tmp_path, capsys, what, *argv, '--accept')
	assert code == rv.EXIT_COMMAND_FAILED and os.path.join(branch, 'out', 'proj') in err, (stdout, err)
	disk.moved_away(target)
	code, stdout, err = restore(tmp_path, capsys, what, *argv, '--accept')
	assert (code, failed_lines(stdout)) == (0, []) and told(elsewhere) == before, stdout + err
	assert not os.path.lexists(os.path.join(target, rv.RESTORE_MARKER_NAME))


@pytest.mark.unit
def test_a_disk_mounted_back_while_accept_looks_at_the_folders_hands_nothing_over(job, tmp_path, capsys, monkeypatch, fake_pool, other_filesystem):
	# FAILS on a draft of round 0.56.4, which goes on with the folders it had met by then. Now the look that finds the disk ends it: nothing is handed over, nothing elsewhere changes,
	# the marker stays, and --accept again, once what the disk holds there is moved away, gives every folder its own
	seed_monitor(job, TREE)
	folders = ('docs', 'sub', 'sub/deep')
	for folder in folders:
		os.chmod(os.path.join(job.monitor, 'proj', folder), 0o711)
	run_backup(job)
	write_rule(job)
	elsewhere = elsewhere_of(tmp_path)
	for folder in folders:
		os.makedirs(os.path.join(elsewhere, folder))
		os.chmod(os.path.join(elsewhere, folder), 0o755)
	what, argv, target, pool, branch = a_pool_with_a_disk_out('a_destination', job, tmp_path, fake_pool, other_filesystem, True)
	disk = DiskBack(monkeypatch, pool, branch, {'out/proj': ('->', elsewhere)}, True)
	command = rv.copy_command
	with monkeypatch.context() as patched:
		patched.setattr(rv, 'copy_command', lambda source, dest: ['false'] if source.endswith('f03.txt') else command(source, dest))
		assert restore(tmp_path, capsys, what, *argv)[0] == rv.EXIT_COMMAND_FAILED
	monkeypatch.setattr(rv, 'RESTORE_COPY_BATCH', 1)
	look, looks = rv.restore_look, []

	def looking(*args):
		looks.append(True)
		# at the walk's last folder
		if len(looks) == 1 + len(folders):
			disk.back()
		return look(*args)
	monkeypatch.setattr(rv, 'restore_look', looking)
	before, kept, marker = told(elsewhere), told(target), marker_of(target)
	code, stdout, err = restore(tmp_path, capsys, what, *argv, '--accept')
	assert disk.is_back and code == rv.EXIT_COMMAND_FAILED, stdout
	# listed first, the disk's link covers the target in the pool's view
	covered = os.path.join(os.path.dirname(pool), 'covered-0')
	assert (told(elsewhere), told(covered), marker_of(covered)) == (before, kept, marker) and len(looks) == 1 + len(folders)
	assert stdout.startswith('Did not keep ') and failed_lines(stdout) == [joined_line('proj', branch)]
	disk.real['rename'](os.path.join(branch, 'out', 'proj'), os.path.join(branch, 'moved'))
	disk.real['unlink'](target)
	disk.real['rename'](covered, target)
	code, stdout, err = restore(tmp_path, capsys, what, *argv, '--accept')
	assert (code, failed_lines(stdout)) == (0, []) and told(elsewhere) == before, stdout + err
	assert {stat.S_IMODE(os.lstat(os.path.join(target, folder)).st_mode) for folder in folders} == {0o711} and not os.path.lexists(os.path.join(target, rv.RESTORE_MARKER_NAME))


@pytest.mark.unit
@pytest.mark.parametrize('holds', ['nothing', 'folders_alone', 'files'])
@pytest.mark.parametrize('form', ['a_destination', 'the_whole_job'])
def test_accept_goes_on_after_a_disk_came_in_its_walk(form, holds, job, tmp_path, capsys, monkeypatch, fake_pool, other_filesystem):
	# FAILS on a draft of round 0.56.4, but for an empty disk below the pool's root: the marker recorded a failed sync, though --accept had copied nothing, and --accept was refused for good. Now
	# --accept again ends it: at once, or, where the disk holds something at the target, once that is moved away, as the refusal says
	backed_up_tree(job)
	what, argv, target, pool, branch = a_pool_with_a_disk_out(form, job, tmp_path, fake_pool, other_filesystem)
	below = 'out/proj' if form == 'a_destination' else ''
	disk = DiskBack(monkeypatch, pool, branch, {os.path.join(below, rel): thing for rel, thing in {'nothing': {}, 'folders_alone': {'docs': None}, 'files': {'mine.txt': 'its own'}}[holds].items()}, False)
	command, argv = rv.copy_command, [arg for arg in argv if arg != '--yes']
	with monkeypatch.context() as patched:
		patched.setattr(rv, 'copy_command', lambda source, dest: ['false'] if source.endswith('f03.txt') else command(source, dest))
		assert restore(tmp_path, capsys, what, *argv, *(() if form == 'a_destination' else ('--yes',)))[0] == rv.EXIT_COMMAND_FAILED
	look, looks = rv.restore_look, []

	def looking(*args):
		looks.append(True)
		if len(looks) == 2:
			disk.back()
		return look(*args)
	with monkeypatch.context() as patched:
		patched.setattr(rv, 'RESTORE_COPY_BATCH', 1)
		patched.setattr(rv, 'restore_look', looking)
		code, stdout, err = restore(tmp_path, capsys, what, *argv, '--accept')
	assert code == rv.EXIT_COMMAND_FAILED and stdout.startswith('Did not keep ') and len(looks) == 2, stdout
	assert failed_lines(stdout) == [joined_line('proj' if form == 'a_destination' else '.', branch)] and 'recopy' not in marker_of(target)
	if holds != 'nothing':
		code, stdout, err = restore(tmp_path, capsys, what, *argv, '--accept')
		assert code == rv.EXIT_COMMAND_FAILED and f'{os.path.normpath(os.path.join(branch, below))}, what {target} is on a disk of its pool, holds something' in err, (stdout, err)
		assert shot(branch) == disk.holds
		disk.moved_away(target)
	code, stdout, err = restore(tmp_path, capsys, what, *argv, '--accept')
	assert (code, failed_lines(stdout)) == (0, []) and stdout.startswith('Kept '), stdout + err
	assert not os.path.lexists(os.path.join(target, rv.RESTORE_MARKER_NAME))


@pytest.mark.unit
def test_a_disk_mounted_back_before_a_files_copy_goes_in_place_stops_its_restore(job, tmp_path, capsys, monkeypatch, fake_pool, other_filesystem):
	# FAILS on a draft of round 0.56.4: a file's restore had no look before its copy went in place. Now the look stops it: nothing is put there, and nothing in the folder off the pool is
	# replaced or left behind
	backed_up_tree(job)
	elsewhere = elsewhere_of(tmp_path)
	what, argv, target, pool, branch = a_pool_with_a_disk_out('a_destination', job, tmp_path, fake_pool, other_filesystem, True)
	# the folder the file goes in is a link on the disk that comes back, listed first, so the pool shows the link there
	disk = DiskBack(monkeypatch, pool, branch, {'out': ('->', elsewhere)}, True)
	copy = rv.cp_af_copy_path

	def coming(*args, **kwargs):
		if not disk.is_back:
			disk.back()
		return copy(*args, **kwargs)
	monkeypatch.setattr(rv, 'cp_af_copy_path', coming)
	before = told(elsewhere)
	code, stdout, err = restore(tmp_path, capsys, f'{job.monitor}/proj/docs/conf.txt', *argv)
	assert disk.is_back and code == rv.EXIT_COMMAND_FAILED, stdout
	assert told(elsewhere) == before and shot(branch) == disk.holds
	assert failed_lines(stdout) == [joined_line('proj/docs/conf.txt', branch)]


@pytest.mark.unit
@pytest.mark.parametrize('listed', ['listed_last', 'listed_first'])
@pytest.mark.parametrize('run', ['first', 'again'])
@pytest.mark.parametrize('form', ['a_file', 'a_folder'])
def test_a_destination_that_is_another_users_link_on_a_disk_of_the_pool_is_refused(form, run, listed, job, tmp_path, capsys, monkeypatch, fake_pool, other_filesystem):
	# FAILS on 0.56.3. A destination that is another user's link, as the pool shows it or on a disk of it, is refused, by a first run and by one run again after a stop,
	# and nothing is written through it; another folder ends with everything restored
	backed_up_tree(job)
	elsewhere = elsewhere_of(tmp_path)
	what, argv, target, pool, branch = a_pool_with_a_disk_out('a_destination', job, tmp_path, fake_pool, other_filesystem, listed == 'listed_first')
	disk, out = DiskBack(monkeypatch, pool, branch, {'out': ('->', elsewhere)}, listed == 'listed_first'), argv[0]
	what = f'{what}/docs/new.txt' if form == 'a_file' else what

	def back():
		disk.back()
		if os.path.islink(out):
			another_users(monkeypatch, out)
	if run == 'first':
		os.rmdir(out)
		back()
	else:
		copy = rv.cp_af_copy_path

		def coming(*args, **kwargs):
			if not disk.is_back:
				back()
			return copy(*args, **kwargs)
		with monkeypatch.context() as patched:
			patched.setattr(rv, 'cp_af_copy_path', coming)
			assert restore(tmp_path, capsys, what, *argv)[0] == rv.EXIT_COMMAND_FAILED and disk.is_back
	assert os.path.islink(out) == (run == 'first' or listed == 'listed_first')
	before = told(elsewhere)
	code, stdout, err = restore(tmp_path, capsys, what, *argv)
	assert told(elsewhere) == before and shot(branch) == disk.holds, (code, stdout, err)
	if os.path.islink(out):
		assert (code, stdout) == (rv.EXIT_USAGE, '') and err.startswith(f'Not restoring into {out}: {turned_reason(out)}; '), (code, stdout, err)
	else:
		assert code != 0 and f'{os.path.join(branch, "out")} is a symlink, not a folder' in err, (code, stdout, err)
	mine = tmp_path / 'mine'
	mine.mkdir()
	code, stdout, err = restore(tmp_path, capsys, what, str(mine), '--version', '0')
	held = os.path.join(rv.list_versions(job.job_vault)[0].path, 'proj')
	assert code == 0 and shot(str(mine)) == ({'new.txt': 'v0-new'} if form == 'a_file' else {'proj': 'folder', **{f'proj/{name}': text for name, text in shot(held).items()}}), (stdout, err)


@pytest.mark.unit
@pytest.mark.parametrize('form', ['open_on_one_disk', 'sticky', 'disks_unlisted', 'closed_on_each'])
def test_a_link_of_ones_own_on_a_pool_is_judged_on_each_disk_too(form, job, tmp_path, capsys, fake_pool):
	# FAILS on 0.56.3 but [closed_on_each]. A link of one's own on a pool is judged on each disk too, by the folder that holds it there; where it is refused, the way out,
	# the folder it leads to by its real path, ends restored
	seed_monitor(job, {'a.txt': 'v0'})
	run_backup(job)
	write_rule(job)
	top = os.path.realpath(tmp_path)
	out, branches = pooled(tmp_path, fake_pool, {'one': ['one'], 'two': ['two']})
	pool = os.path.dirname(out)
	mine = tmp_path / 'mine'
	mine.mkdir()
	for folder, mode in ((f'{pool}/shared', 0o755), *((f'{branch}/shared', 0o1777 if form == 'sticky' else 0o777 if (form, name) == ('open_on_one_disk', 'two') else 0o755)
			for name, branch in branches.items())):
		os.makedirs(folder)
		os.chmod(folder, mode)
	link = f'{pool}/shared/out'
	os.symlink(mine, link)
	if form == 'disks_unlisted':
		fake_pool.unreadable_pools[os.path.realpath(pool)] = errno.EIO
	code, stdout, err = restore(tmp_path, capsys, f'{job.monitor}/a.txt', link, '--version', '0')
	if form != 'closed_on_each':
		reason = f'the disks of the pool that holds the link {link} cannot be listed' if form == 'disks_unlisted' else turned_reason(link)
		assert (code, stdout, err) == (rv.EXIT_USAGE, '', f'Not restoring into {link}: {reason}; give the folder by its real path, {os.path.realpath(mine)}, once you '
			'have looked that it is the one you mean\n')
		assert os.listdir(mine) == []
		code, stdout, err = restore(tmp_path, capsys, f'{job.monitor}/a.txt', str(mine), '--version', '0')
	assert (code, err) == (0, ''), stdout
	assert shot(str(mine)) == {'a.txt': 'v0'}
	if form == 'disks_unlisted':
		# so with a job's path through that link: the daemon starts, says the same, and leaves the row as it is
		rows = open(write_rule(job._replace(monitor=link)), encoding='utf-8').read()
		assert rv.parse_rules(job.rule_path)[0].mon_path == link and open(job.rule_path, encoding='utf-8').read() == rows
		assert f'has Path Monitoring {link}, where {reason}: the job goes by what it leads to, now {os.path.realpath(mine)}\n' in capsys.readouterr().out


def every_kind(job, tree=None):
	'''A version of proj with files, links and a FIFO; proj in the version.'''
	seed_monitor(job, tree or {'proj/a.txt': 'a-v0', 'proj/b.txt': 'b-v0', 'proj/sub/c.txt': 'c-v0'})
	os.symlink('nowhere', os.path.join(job.monitor, 'proj', 'link'))
	os.symlink('a.txt', os.path.join(job.monitor, 'proj', 'sub', 'link'))
	os.mkfifo(os.path.join(job.monitor, 'proj', 'pipe'), 0o640)
	run_backup(job)
	write_rule(job)
	return os.path.join(rv.list_versions(job.job_vault)[0].path, 'proj')


def same_entries(target, held):
	'''Whether target holds what held does, each entry but a folder with its mode and time and under one name.'''
	def told(top):
		found = {rel: os.lstat(os.path.join(top, rel)) for rel in shot(top)}
		return {rel: (st.st_mode, st.st_mtime_ns) for rel, st in found.items()}
	return shot(target) == shot(held) and told(target) == told(held) and all(os.lstat(os.path.join(target, rel)).st_nlink == 1 for rel, what in shot(target).items() if what != 'folder')


@pytest.mark.unit
@pytest.mark.parametrize('code', ['EPERM', 'EOPNOTSUPP', 'ENOSYS', 'EINVAL', 'EIO', 'EMLINK', 'EACCES'])
def test_every_kind_is_restored_where_a_hard_link_fails_by_any_errno(code, job, tmp_path, capsys, monkeypatch, fake_pool):
	# FAILS for ENOSYS, EINVAL, EIO, EMLINK and EACCES: 0.56.3 fails a restored file with the link's own error (FAILED ...: Function not implemented, on sshfs
	# or rclone), so it can never be restored there; for EPERM and EOPNOTSUPP at the folder, which it put in place by a rename and asked no link for. Now a link
	# is asked for a file restored alone, and for each entry of a folder restored onto a pool, and whatever a link fails with, a look and a rename take its place
	held = every_kind(job)
	asked = []

	def link(src, dst, **kwargs):
		asked.append(os.path.basename(dst))
		raise OSError(getattr(errno, code), os.strerror(getattr(errno, code)), dst)
	monkeypatch.setattr(os, 'link', link)
	for name in ('a.txt', 'link', 'pipe'):
		alone = tmp_path / f'alone-{name}'
		alone.mkdir()
		exit_code, stdout, err = restore(tmp_path, capsys, f'{job.monitor}/proj/{name}', str(alone), '--version', '0')
		assert (exit_code, os.listdir(alone)) == (0, [name]), stdout
	assert asked == ['a.txt', 'link', 'pipe']
	asked.clear()
	out, _ = pooled(tmp_path, fake_pool, {'one': ['one']})
	exit_code, stdout, err = restore(tmp_path, capsys, f'{job.monitor}/proj', out, '--version', '0')
	assert exit_code == 0 and same_entries(os.path.join(out, 'proj'), held), stdout
	assert sorted(asked) == ['a.txt', 'b.txt', 'c.txt', 'link', 'link', 'pipe']


@pytest.mark.unit
def test_a_kill_between_the_link_and_the_removal_of_the_copys_name_leaves_what_a_run_again_finishes(job, tmp_path, capsys, fake_pool):
	# FAILS: 0.56.3 renames each copy into place, so the kill at the first removal of a copy's own name never comes. Now an entry put in place on a pool is
	# there under two names for a moment: a kill in it leaves both, and the run again removes the copy's own name and ends with one name each
	held = every_kind(job)
	out, _ = pooled(tmp_path, fake_pool, {'one': ['one']})
	target = os.path.join(out, 'proj')
	pid = os.fork()
	if not pid:
		def dying(call):
			def removing(path, *args, **kwargs):
				if os.fsdecode(path).endswith(rv.PARTIAL_COPY_SUFFIX):
					os._exit(9)
				return call(path, *args, **kwargs)
			return removing
		try:
			os.remove, os.unlink = dying(os.remove), dying(os.unlink)
			restore(tmp_path, capsys, f'{job.monitor}/proj', out, '--version', '0')
		finally:
			os._exit(1)
	assert os.waitstatus_to_exitcode(os.waitpid(pid, 0)[1]) == 9
	left = partials(target)
	assert left and [rel for rel, what in shot(target).items() if what != 'folder' and os.lstat(os.path.join(target, rel)).st_nlink == 2]
	code, stdout, err = restore(tmp_path, capsys, f'{job.monitor}/proj', out, '--version', '0')
	assert code == 0 and same_entries(target, held), stdout


def disks_not_listed(monkeypatch):
	'''The disks holding a restore's folder cannot be listed as it opens the handles its syncs go through, so nothing tells whether it is on a pool.'''
	vault_disks = rv.vault_disks

	def listing(path, roots=False):
		if roots:
			raise OSError(errno.EIO, os.strerror(errno.EIO), path)
		return vault_disks(path)
	monkeypatch.setattr(rv, 'vault_disks', listing)


def marker_side_names(monkeypatch):
	'''The partial names a restore gives the files beside its marker, which are no copy's: the marker as it is written, and the block kept for that.'''
	partial_copy_path, names = rv.partial_copy_path, []

	def naming(dest):
		name = partial_copy_path(dest)
		if os.path.basename(dest) == rv.RESTORE_MARKER_NAME:
			names.append(name)
		return name
	monkeypatch.setattr(rv, 'partial_copy_path', naming)
	return names


@pytest.mark.unit
@pytest.mark.parametrize('where', ['off_a_pool', 'on_a_pool', 'disks_that_cannot_be_listed'])
def test_a_folders_restore_links_its_copies_into_place_on_a_pool_alone(where, job, tmp_path, capsys, monkeypatch, fake_pool):
	# FAILS [off_a_pool]: a draft of round 0.56.4 links each copy into place off a pool too, and removes the copy's own name after. In the restore's own folder, which no other user
	# can write in, a look and a rename do: nothing is replaced, no hard link is made, no name removed, and no rename with a flag asked, for a file that nobody may write either: that one
	# is for a file restored alone. [disks_that_cannot_be_listed] FAILS too: by a rename, though the folder may be on a pool
	held = every_kind(job)
	os.chmod(os.path.join(held, 'b.txt'), 0o444)
	out = pooled(tmp_path, fake_pool, {'one': ['one']})[0] if where == 'on_a_pool' else destination(tmp_path)
	if where == 'disks_that_cannot_be_listed':
		disks_not_listed(monkeypatch)
	linked, removed, beside = [], [], marker_side_names(monkeypatch)
	monkeypatch.setattr(rv, 'LIBC_RENAMEAT2', lambda *args: pytest.fail('a rename with a flag'))
	link = os.link

	def linking(src, dst, **kwargs):
		linked.append(os.path.basename(dst))
		return link(src, dst, **kwargs)

	def removing(call):
		def calling(path, *args, **kwargs):
			if os.fsdecode(path).endswith(rv.PARTIAL_COPY_SUFFIX) and path not in beside:
				removed.append(path)
			return call(path, *args, **kwargs)
		return calling
	monkeypatch.setattr(os, 'link', linking)
	for name in ('remove', 'unlink'):
		monkeypatch.setattr(os, name, removing(getattr(os, name)))
	code, stdout, err = restore(tmp_path, capsys, f'{job.monitor}/proj', out, '--version', '0')
	# in place, and not known to be on disk where the disks cannot be listed: the marker stays
	assert (code == rv.EXIT_COMMAND_FAILED and marker_of(os.path.join(out, 'proj')) if where == 'disks_that_cannot_be_listed' else code == 0 and same_entries(os.path.join(out, 'proj'), held)), stdout
	assert sorted(linked) == (['a.txt', 'b.txt', 'c.txt', 'link', 'link', 'pipe'] if where != 'off_a_pool' else [])
	assert len(removed) == len(linked)


@pytest.mark.unit
@pytest.mark.parametrize('where', ['on_a_pool', 'a_folder_that_cannot_be_opened', 'disks_that_cannot_be_listed'])
def test_a_file_alone_goes_in_place_by_a_link_where_its_folder_is_or_may_be_on_a_pool(where, job, tmp_path, capsys, monkeypatch, fake_pool):
	# pin (0.56.4 links every file restored alone): a rename through a pool takes the name off every other disk, so none is tried before the link where nothing tells that the folder is off one,
	# for a file that nobody may write either, which off a pool goes by a rename
	out = a_file_to_restore_alone(job, tmp_path, 0o444)[0]
	if where == 'on_a_pool':
		out = pooled(tmp_path, fake_pool, {'one': ['one'], 'two': ['two']})[0]
	open_ = os.open

	def opening(path, flags, *args, **kwargs):
		if where == 'a_folder_that_cannot_be_opened' and os.fspath(path) == out and flags & os.O_DIRECTORY:
			raise PermissionError(errno.EACCES, os.strerror(errno.EACCES), path)
		return open_(path, flags, *args, **kwargs)
	monkeypatch.setattr(os, 'open', opening)
	if where == 'disks_that_cannot_be_listed':
		disks_not_listed(monkeypatch)
	called = placed_by(monkeypatch, os.path.join(out, 'a.txt'))
	code, stdout, err = restore(tmp_path, capsys, f'{job.monitor}/a.txt', out, '--version', '0')
	assert called == ['link'] and shot(out) == {'a.txt': 'a'}, stdout
	# in place, and not known to be on disk where the disks cannot be listed
	assert code == (rv.EXIT_COMMAND_FAILED if where == 'disks_that_cannot_be_listed' else 0), stdout


@pytest.mark.unit
@pytest.mark.parametrize('form', ['a_folder', 'a_file'])
def test_a_copys_own_name_that_cannot_be_removed_is_named(form, job, tmp_path, capsys, monkeypatch, fake_pool):
	# FAILS: a draft of round 0.56.4 says nothing where it cannot remove it, and the restore says done: the entry is there under a second, hidden name, which a job restored in
	# place backs up as a file of its own
	every_kind(job)
	out, _ = pooled(tmp_path, fake_pool, {'one': ['one']})
	real = {name: getattr(os, name) for name in ('remove', 'unlink')}
	beside = marker_side_names(monkeypatch)

	def refused(name):
		def call(path, *args, **kwargs):
			if os.fsdecode(path).endswith(rv.PARTIAL_COPY_SUFFIX) and path not in beside:
				raise PermissionError(errno.EPERM, os.strerror(errno.EPERM), path)
			return real[name](path, *args, **kwargs)
		return call
	for name in real:
		monkeypatch.setattr(os, name, refused(name))
	path = f'{job.monitor}/proj' + ('' if form == 'a_folder' else '/a.txt')
	code, stdout, err = restore(tmp_path, capsys, path, out, '--version', '0')
	left = partials(out)
	assert (code, failed_lines(stdout)) == (0, []) and left, stdout
	warned = [line for line in stdout.splitlines() if line.startswith('WARNING')]
	assert sorted(line.rsplit(' ', 1)[1] for line in warned) == sorted(os.path.join(out, rel) for rel in left), stdout
	assert all('restored, but the hidden name it was copied under stays beside it (Operation not permitted): remove ' in line for line in warned)


@pytest.mark.unit
@pytest.mark.parametrize('kind', ['a.txt', 'link', 'pipe'])
def test_a_folder_at_a_copys_own_name_stays_with_all_it_holds(kind, job, tmp_path, capsys, monkeypatch):
	# FAILS on a draft of round 0.56.4. What a restore copies is never a folder, so one at a copy's own name is not the restore's: the copy fails, named, and the folder stays with all it holds
	every_kind(job)
	out, command = destination(tmp_path), rv.copy_command

	def copying(source, dest):
		put(dest, {'mine.txt': 'mine', 'deep/more.txt': 'more'})
		return command(source, dest)
	monkeypatch.setattr(rv, 'copy_command', copying)
	code, stdout, err = restore(tmp_path, capsys, f'{job.monitor}/proj/{kind}', out, '--version', '0')
	(line,) = failed_lines(stdout)
	(name,) = os.listdir(out)
	assert code == rv.EXIT_COMMAND_FAILED and line.startswith(f'FAILED proj/{kind}: cp: ') and name in line, stdout
	assert shot(os.path.join(out, name)) == {'mine.txt': 'mine', 'deep': 'folder', 'deep/more.txt': 'more'}


@pytest.mark.unit
def test_a_stop_leaves_a_folder_at_a_copys_own_name_with_all_it_holds(job, tmp_path, capsys, monkeypatch):
	# FAILS on a draft of round 0.56.4. What a restore copies is never a folder, so one at a copy's own name stays with all it holds where a signal stops the restore too. The restore's own
	# copies go, and the same restore again goes on to its end
	held = every_kind(job)
	out, command, copied = destination(tmp_path), rv.copy_command, []

	def copying(source, dest):
		copied.append(dest)
		if len(copied) == 3:
			put(dest, {'mine.txt': 'mine', 'deep/more.txt': 'more'})
			rv.RESTORE_STOP.set()
		return command(source, dest)
	with monkeypatch.context() as patched:
		patched.setattr(rv, 'copy_command', copying)
		code, stdout, err = restore(tmp_path, capsys, f'{job.monitor}/proj', out, '--version', '0')
	target = os.path.join(out, 'proj')
	assert code == rv.EXIT_COMMAND_FAILED and len(copied) == 3 and 'Interrupted: ' in err, (stdout, err)
	assert partials(target) == [os.path.relpath(copied[-1], target)]
	assert shot(copied[-1]) == {'mine.txt': 'mine', 'deep': 'folder', 'deep/more.txt': 'more'}
	shutil.rmtree(copied[-1])
	code, stdout, err = restore(tmp_path, capsys, f'{job.monitor}/proj', out, '--version', '0')
	assert code == 0 and same_entries(target, held), stdout


def followed_links(monkeypatch, top):
	'''The links below top that a stat follows from here on, in the list returned.'''
	followed, real = [], os.stat

	def stat_(path, *args, **kwargs):
		if not isinstance(path, int) and kwargs.get('follow_symlinks', True) and os.fsdecode(path).startswith(top + '/') and os.path.islink(path):
			followed.append(path)
		return real(path, *args, **kwargs)
	monkeypatch.setattr(os, 'stat', stat_)
	return followed


@pytest.mark.unit
def test_a_restored_link_is_never_followed(job, tmp_path, capsys, monkeypatch, fake_pool):
	# FAILS: a draft of round 0.56.4 removes each copy's own name by remove_entry(), which asked os.path.isdir() first: a stat of wherever a restored link leads, which on a
	# dead NFS or sshfs mount holds the restore, and mounts an autofs one
	seed_monitor(job, {'proj/a.txt': 'a'})
	os.symlink(str(tmp_path), os.path.join(job.monitor, 'proj', 'link'))
	run_backup(job)
	write_rule(job)
	out, _ = pooled(tmp_path, fake_pool, {'one': ['one']})
	followed = followed_links(monkeypatch, out)
	code, stdout, err = restore(tmp_path, capsys, f'{job.monitor}/proj', out, '--version', '0')
	assert code == 0 and os.readlink(os.path.join(out, 'proj', 'link')) == str(tmp_path), stdout
	assert followed == []


@pytest.mark.unit
@pytest.mark.parametrize('verb', ['remove_now', 'discard_copies'])
def test_a_batch_removes_a_link_without_following_it(verb, tmp_path, monkeypatch):
	# FAILS: a draft of round 0.56.4 asks os.path.isdir() before os.path.islink(): a stat of wherever the link leads, the daemon's too
	link = tmp_path / 'link'
	os.symlink(str(tmp_path), link)
	followed = followed_links(monkeypatch, str(tmp_path))
	if verb == 'remove_now':
		rv.TreeWriter(str(tmp_path)).remove_now('link')
	else:
		rv.discard_copies([rv.PendingCopy(None, 'source', str(link), str(tmp_path / 'place'), new=True)])
	assert not os.path.lexists(link) and followed == []


@pytest.mark.unit
@pytest.mark.parametrize('where', ['off_a_pool', 'on_a_pool', 'on_a_share_listed_meanwhile', 'a_whole_job_on_a_share_listed_meanwhile'])
def test_the_second_of_two_names_that_differ_in_case_alone_is_named_where_the_target_holds_one(where, job, tmp_path, capsys, monkeypatch, fake_pool):
	# FAILS: 0.56.3 renames the second over the first and says done, exit 0: one file of the pair is not restored and nothing says so. A target that does not
	# tell upper case from lower (exFAT, FAT, a Windows share) is stood in for: a name is found under whatever case the folder holds it. Now the second is a
	# failure that names it and leaves the first, the restore finishes without it, exit 1, and no run again is offered, as one would put it over the first.
	# [listed_meanwhile] FAILS where a name is looked at before its copy: an SMB client that holds a listing of the folder, as another program lists it, takes a name it
	# was once told is missing for missing after the other one came, so the look before the rename finds it free (stood in for; run on Samba in the test VM).
	# The whole job goes in place, into its empty folder
	held = every_kind(job, {'proj/Makefile': 'one of them', 'proj/makefile': 'the other', 'proj/sub/c.txt': 'c-v0'})
	out = pooled(tmp_path, fake_pool, {'one': ['one']})[0] if where == 'on_a_pool' else destination(tmp_path)
	argv = [f'{job.monitor}/proj', out]
	if where.startswith('a_whole_job'):
		shutil.rmtree(job.monitor)
		os.mkdir(job.monitor)
		out, argv = os.path.realpath(job.monitor), [job.monitor, '--in-place', '--yes']
	target, missing = os.path.join(out, 'proj'), set()

	def there(path):
		'''path by the name its folder holds it under, for one below the target's folder.'''
		if isinstance(path, int) or not os.fsdecode(path).startswith(out + '/'):
			return path
		folder, name = os.path.split(os.fsdecode(path))
		with contextlib.suppress(OSError), os.scandir(folder) as entries:
			return next((entry.path for entry in entries if entry.name.casefold() == name.casefold()), path)
		return path
	def told_missing(path, look):
		'''The look at path, as a client answers it that holds a listing of its folder.'''
		if not where.endswith('listed_meanwhile') or isinstance(path, int):
			return look(there(path))
		if path in missing:
			return look(os.path.join(tmp_path, 'gone', 'gone'))
		with contextlib.suppress(OSError):
			if look(there(path)):
				return look(there(path))
		missing.add(path)
		return look(os.path.join(tmp_path, 'gone', 'gone'))
	# the fresh look (statx) finds a name under any case too, as on such a filesystem
	monkeypatch.setattr(rv, 'there_now', lambda path, call=rv.there_now, **_: told_missing(path, call))
	real ={name: getattr(os, name) for name in ('link', 'rename', 'replace', 'lstat')}
	for name in ('link', 'rename', 'replace'):
		monkeypatch.setattr(os, name, lambda src, dst, call=real[name], **kwargs: call(src, there(dst), **kwargs))
	def lstat(path, *args, **kwargs):
		'''By the name's any case; and [listed_meanwhile] a name put in place since is there under its own.'''
		if args or kwargs:
			return real['lstat'](path, *args, **kwargs)
		with contextlib.suppress(OSError):
			if where.endswith('listed_meanwhile') and not isinstance(path, int):
				return real['lstat'](path)
		return told_missing(path, real['lstat'])
	monkeypatch.setattr(os, 'lstat', lstat)
	code, stdout, err = restore(tmp_path, capsys, *argv, '--version', '0')
	got = shot(target)
	(kept, text), = [(rel, what) for rel, what in got.items() if rel.casefold() == 'makefile']
	other = 'makefile' if kept == 'Makefile' else 'Makefile'
	assert code == rv.EXIT_COMMAND_FAILED and text == shot(held)[kept], (stdout, got)
	assert failed_lines(stdout) == [f'FAILED proj/{other}: {os.path.join(target, other)} appeared while restoring; left untouched; restore that entry alone into another folder']
	assert rv.RESTORE_MARKER_NAME not in got and partials(target) == [] and 'run the same restore again' not in stdout


@pytest.mark.unit
def test_a_whole_jobs_first_run_in_place_clears_no_partial_copies(job, tmp_path, capsys, monkeypatch):
	# FAILS: each folder was cleared as for a run again, though the job's folder is empty. Where the target does not tell upper case from lower, Sub and sub are one folder, and
	# the second look at it took out the copies of the first that waited to go in place: FAILED proj/Sub/x: [Errno 2] (run on Samba in the test VM). A run again clears still
	every_kind(job, {'proj/Sub/x': 'x', 'proj/sub/y': 'y'})
	shutil.rmtree(job.monitor)
	os.mkdir(job.monitor)
	cleared, copy = [], rv.copy_command
	monkeypatch.setattr(rv, 'remove_stale_partials', lambda folder, *rest, call=rv.remove_stale_partials: (cleared.append(os.path.relpath(folder, job.monitor)), call(folder, *rest)))
	with monkeypatch.context() as patched:
		patched.setattr(rv, 'copy_command', lambda source, dest: ['false'] if source.endswith('/y') else copy(source, dest))
		code, stdout, _ = restore(tmp_path, capsys, job.monitor, '--in-place', '--yes', '--version', '0')
	assert code == rv.EXIT_COMMAND_FAILED and len(failed_lines(stdout)) == 1 and cleared == [], stdout
	assert restore(tmp_path, capsys, job.monitor, '--in-place', '--yes', '--version', '0')[0] == 0
	assert {'.', 'proj/Sub', 'proj/sub'} <= set(cleared)


@pytest.mark.unit
def test_a_run_again_leaves_its_own_waiting_copies_in_two_folders_that_are_one(job, tmp_path, capsys, monkeypatch):
	# FAILS: at each run again FAILED proj/Sub/x: [Errno 2] (or proj/sub/y, by the order the vault lists them in). Where the target does not tell upper case from lower, Sub and sub are
	# one folder, stood in for by a link at the second name to the first: the second look at it took out the copy of the first that waited to go in place. An older run's copy goes still
	seed_monitor(job, {'proj/Sub/x': 'x', 'proj/sub/y': 'y'})
	run_backup(job)
	write_rule(job)
	out = destination(tmp_path)
	target, other = os.path.join(out, 'proj'), {'Sub': 'sub', 'sub': 'Sub'}
	make, meta, waited, older, beside = rv.make_restore_folder, rv.restore_folder_meta, [], [], marker_side_names(monkeypatch)
	copies = lambda: [rel for rel in partials(target) if os.path.join(target, rel) not in beside]

	def making(dest):
		first = os.path.join(target, other.get(os.path.basename(dest), 'none'))
		if not os.path.isdir(first) or os.path.islink(first):
			return make(dest)
		if not os.path.lexists(dest):
			os.symlink(os.path.basename(first), dest)
		if again:
			wait_until(copies, message='no copy waits')
			waited.extend(copies())
			# planted now, for the second look at the one folder to take, beside the copy that waits
			older.append(rv.partial_copy_path(os.path.join(first, 'x')))
			put(first, {os.path.basename(older[0]): 'half'})
		return None
	monkeypatch.setattr(rv, 'make_restore_folder', making)
	# the hand-over follows no link
	monkeypatch.setattr(rv, 'restore_folder_meta', lambda source, dest, **kwargs: meta(source, os.path.realpath(dest), **kwargs))
	again = False
	with monkeypatch.context() as patched:
		patched.setattr(rv, 'copy_command', lambda source, dest: ['false'])
		assert restore(tmp_path, capsys, f'{job.monitor}/proj', out, '--version', '0')[0] == rv.EXIT_COMMAND_FAILED
	again = True
	code, stdout, err = restore(tmp_path, capsys, f'{job.monitor}/proj', out, '--version', '0')
	assert (code, failed_lines(stdout)) == (0, []), stdout + err
	assert len(waited) == 1 and os.path.basename(waited[0]) != os.path.basename(older[0])
	assert shot(os.path.realpath(os.path.join(target, 'Sub'))) == {'x': 'x', 'y': 'y'}


@pytest.mark.unit
@pytest.mark.parametrize('command', ['a_run_again', 'accept'])
def test_an_older_runs_copy_that_cannot_be_removed_is_a_warning(command, job, tmp_path, capsys, monkeypatch):
	# pin: 0.56.4 warns alike, for the target and for a folder in it, and goes on to its end
	every_kind(job)
	out, copy = destination(tmp_path), rv.copy_command
	target = os.path.join(out, 'proj')
	with monkeypatch.context() as patched:
		patched.setattr(rv, 'copy_command', lambda source, dest: ['false'] if source.endswith('b.txt') else copy(source, dest))
		assert restore(tmp_path, capsys, f'{job.monitor}/proj', out, '--version', '0')[0] == rv.EXIT_COMMAND_FAILED
	older = [rv.partial_copy_path(os.path.join(folder, 'x')) for folder in (target, os.path.join(target, 'sub'))]
	for path in older:
		put(os.path.dirname(path), {os.path.basename(path): 'half'})
	unlink = os.unlink

	def refused(path, *args, **kwargs):
		if path in older:
			raise PermissionError(errno.EPERM, os.strerror(errno.EPERM), path)
		return unlink(path, *args, **kwargs)
	monkeypatch.setattr(os, 'unlink', refused)
	code, stdout, err = restore(tmp_path, capsys, f'{job.monitor}/proj', out, '--version', '0', *(['--accept'] if command == 'accept' else []))
	assert (code, failed_lines(stdout)) == (0, []), stdout + err
	assert {line for line in stdout.splitlines() if 'an earlier run left' in line} == {
		f"WARNING {rel}: partial files an earlier run left could not be removed: [Errno {errno.EPERM}] {os.strerror(errno.EPERM)}: '{path}'" for rel, path in zip(('proj', 'proj/sub'), older)}
	assert sorted(partials(target)) == sorted(os.path.relpath(path, target) for path in older)


@pytest.mark.unit
@pytest.mark.parametrize('run', ['first', 'again'])
def test_a_folder_that_appears_at_a_restored_files_name_is_left_with_all_in_it(run, job, tmp_path, capsys, monkeypatch):
	# FAILS: 0.56.3 removes the folder with all in it and puts the file in its place, exit 0. The folder comes once the restore has looked at the name, as the file is copied
	held = every_kind(job)
	out = destination(tmp_path)
	target = os.path.join(out, 'proj')
	if run == 'again':
		command = rv.copy_command
		with monkeypatch.context() as patched:
			patched.setattr(rv, 'copy_command', lambda source, dest: ['false'] if source.endswith('a.txt') else command(source, dest))
			assert restore(tmp_path, capsys, f'{job.monitor}/proj', out, '--version', '0')[0] == rv.EXIT_COMMAND_FAILED
	copy = rv.cp_af_copy_path

	def copying(source, dest, *args, **kwargs):
		done = copy(source, dest, *args, **kwargs)
		if dest.endswith('/proj/a.txt'):
			put(dest, {'mine.txt': 'mine'})
		return done
	monkeypatch.setattr(rv, 'cp_af_copy_path', copying)
	code, stdout, err = restore(tmp_path, capsys, f'{job.monitor}/proj', out, '--version', '0')
	got = shot(target)
	assert code == rv.EXIT_COMMAND_FAILED and (got['a.txt'], got.get('a.txt/mine.txt')) == ('folder', 'mine'), stdout
	(line,) = failed_lines(stdout)
	assert line.startswith('FAILED proj/a.txt: ') and partials(target) == []
	assert {rel: what for rel, what in got.items() if rel in shot(held) and rel != 'a.txt'} == {rel: what for rel, what in shot(held).items() if rel != 'a.txt'}


# the same on a real pool (the test VM): root, a real mergerfs over a folder of each of two ext4 loop disks, one unmounted as the restore begins and mounted
# again while it copies

OTHER = 65533


@contextlib.contextmanager
def a_real_pool_of_folders(at, policy, first, folder):
	'''A real mergerfs at at over a folder of each of two ext4 loop disks mounted in folder, creating by policy, the second disk listed first with first: (the second LoopImage, the two branches).'''
	mounts = [os.path.join(os.path.realpath(folder), name) for name in ('one', 'two')]
	branches = [os.path.join(mount, 'media') for mount in mounts]
	image = os.path.join(SCRATCH, 'disk-back')
	with LoopImage(image, 64, mount_point=mounts[0], filesystem='ext4'), LoopImage(image, 64, mount_point=mounts[1], filesystem='ext4') as two:
		for branch in branches:
			os.mkdir(branch)
		os.makedirs(at, exist_ok=True)
		options = MERGERFS_OPTIONS.replace('category.create=pfrd', f'category.create={policy}')
		subprocess.run(['mergerfs', ':'.join(reversed(branches) if first else branches), at, '-o', options], check=True)
		try:
			yield two, branches
		finally:
			subprocess.run(['fusermount3', '-u', '-z', at], check=True)


def through_a_real_pool(form, run, policy, first, things, job, tmp_path, capsys, monkeypatch, folder):
	'''
	A restore, form and run as in the tests above, with the second disk out as it begins and mounted again, holding things at proj, as the second copy starts:
	it fails for that disk, which holds all it held. Then the way out that the run again prints, which ends with everything restored.
	'''
	backed_up_tree(job)
	monkeypatch.setattr(rv, 'RESTORE_COPY_BATCH', BATCH)
	at = str(tmp_path / 'pool')
	if form == 'the_whole_job':
		at = os.path.realpath(job.monitor)
		shutil.rmtree(os.path.join(at, 'proj'))
	with a_real_pool_of_folders(at, policy, first, folder) as (disk, branches):
		if form == 'a_destination':
			for branch in branches:
				os.mkdir(os.path.join(branch, 'out'))
			what, argv, target, rel = f'{job.monitor}/proj', (os.path.join(at, 'out'), '--version', '0'), os.path.join(at, 'out', 'proj'), 'proj'
		else:
			what, argv, target, rel = job.monitor, ('--in-place', '--version', '0', '--yes'), at, '.'
		branch = branches[1]
		place = os.path.normpath(os.path.join(branch, os.path.relpath(target, at)))
		below = os.path.normpath(os.path.join(place, '..' if form == 'a_destination' else '.', 'proj'))
		put(below, things)
		for name, thing in things.items():
			if isinstance(thing, tuple):
				os.lchown(os.path.join(below, name), OTHER, OTHER)
		holds = shot(branch)
		subprocess.run(['umount', disk.mount_point], check=True)
		if run == 'again':
			cut_after_two_batches(tmp_path, capsys, monkeypatch, target, what, argv)
		copy, copied = rv.cp_af_copy_path, []

		def coming(*args, **kwargs):
			copied.append(True)
			if len(copied) == 2:
				disk.mount()
			return copy(*args, **kwargs)
		with monkeypatch.context() as patched:
			patched.setattr(rv, 'cp_af_copy_path', coming)
			code, stdout, err = restore(tmp_path, capsys, what, *argv)
		assert code == rv.EXIT_COMMAND_FAILED and joined_line(rel, branch) in failed_lines(stdout), stdout
		# the pool may have put a folder of the restore's, or its marker, on the disk that is back: what was there is as it was
		now = shot(branch)
		assert {name: now.get(name) for name in holds} == holds
		assert len(copied) < 2 * BATCH and partials(branch) == []
		code, stdout, err = restore(tmp_path, capsys, what, *argv)
		assert code == rv.EXIT_COMMAND_FAILED and place in err, err
		moved = os.path.join(disk.mount_point, 'moved')
		os.mkdir(moved)
		for name in os.listdir(place):
			if name != rv.RESTORE_MARKER_NAME:
				os.rename(os.path.join(place, name), os.path.join(moved, name))
		# the pool shows a name moved away behind it for its cache times, 1 s by default, less than it takes by hand
		time.sleep(1.5)
		code, stdout, err = restore(tmp_path, capsys, what, *argv)
		assert (code, failed_lines(stdout)) == (0, []), stdout + err
		assert shot(target) == shot(os.path.join(rv.list_versions(job.job_vault)[0].path, 'proj' if form == 'a_destination' else ''))


@pytest.mark.privileged
@needs_mergerfs
@needs_ext4
@pytest.mark.parametrize('policy', ['pfrd', 'epmfs', 'all'])
@pytest.mark.parametrize('listed', ['listed_last', 'listed_first'])
@pytest.mark.parametrize('run', ['first', 'again'])
@pytest.mark.parametrize('form', ['a_destination', 'the_whole_job'])
def test_a_real_disk_mounted_back_while_a_restore_copies_keeps_what_it_holds(form, run, listed, policy, job, tmp_path, capsys, monkeypatch, off_the_root):  # noqa: F811
	# FAILS on 0.56.3 at the disk's line (run in the test VM). The stand-in's test above on a real mergerfs, the disk holding some of each
	things = {'f00.txt': 'newer', 'f01.txt/mine.txt': 'a folder of its own', 'f02.txt': ('->', 'elsewhere'), 'f03.txt': FIFO, 'f11.txt': 'newer too', 'docs/conf.txt': 'newer-conf', 'mine.txt': 'its own'}
	through_a_real_pool(form, run, policy, listed == 'listed_first', things, job, tmp_path, capsys, monkeypatch, off_the_root)


@pytest.mark.privileged
@needs_mergerfs
@needs_ext4
@pytest.mark.parametrize('listed', ['listed_last', 'listed_first'])
@pytest.mark.parametrize('run', ['first', 'again'])
def test_nothing_is_put_where_a_link_on_a_real_disk_mounted_back_while_a_restore_copies_leads(run, listed, job, tmp_path, capsys, monkeypatch, off_the_root):  # noqa: F811
	# FAILS on 0.56.3 at the disk's line (run in the test VM)
	elsewhere = tmp_path / 'elsewhere'
	write_tree(str(elsewhere), {'conf.txt': 'the one there', 'other': 'x'})
	through_a_real_pool('a_destination', run, 'pfrd', listed == 'listed_first', {'docs': ('->', str(elsewhere)), 'f00.txt': 'newer'}, job, tmp_path, capsys, monkeypatch, off_the_root)
	assert shot(str(elsewhere)) == {'conf.txt': 'the one there', 'other': 'x'}


@pytest.mark.privileged
@needs_mergerfs
@needs_ext4
@pytest.mark.parametrize('where', ['off_a_pool', 'below_a_disk_of_the_pool'])
def test_a_disk_fstab_names_inside_what_is_restored_is_refused_until_it_is_mounted_or_its_line_goes_on_real_mounts(where, job, tmp_path, capsys, monkeypatch, off_the_root):  # noqa: F811
	# FAILS on 0.56.3 (run in the test VM): exit 0 at the first run with fstab naming the point. The stand-in's test in
	# tests/test_restore_pool.py on the kernel's own mount table: a point inside the target, or inside its place on a disk of a real pool, with nothing mounted there. A run
	# again of an unfinished restore, whose folder for it is there, goes on once a disk is mounted there too, and off a pool puts the file on it
	backed_up_tree(job)
	monkeypatch.setattr(rv, 'RESTORE_COPY_BATCH', BATCH)
	at = str(tmp_path / 'pool')
	with a_real_pool_of_folders(at, 'pfrd', False, off_the_root) as (_, branches):
		tops = [str(off_the_root / 'plain')] if where == 'off_a_pool' else branches
		for top in tops:
			os.makedirs(os.path.join(top, 'out'))
		out = os.path.join(tops[0] if where == 'off_a_pool' else at, 'out')
		what, argv, target = f'{job.monitor}/proj', (out, '--version', '0'), os.path.join(out, 'proj')
		point = os.path.join(os.path.realpath(tops[0]), 'out', 'proj', 'sub')
		said = f'Not restoring to {os.path.realpath(target)}: {point} is not mounted ({rv.FSTAB_PATH} names it), so what is restored in it would be hidden once it is.'
		write_fstab(point)
		code, stdout, err = restore(tmp_path, capsys, what, *argv)
		assert (code, stdout) == (rv.EXIT_COMMAND_FAILED, '') and err.startswith(said) and os.listdir(out) == [], (code, stdout, err)
		write_fstab()
		cut_after_two_batches(tmp_path, capsys, monkeypatch, target, what, argv)
		write_fstab(point)
		code, stdout, err = restore(tmp_path, capsys, what, *argv)
		assert (code, stdout) == (rv.EXIT_COMMAND_FAILED, '') and err.startswith(said), (code, stdout, err)
		with ScratchTmpfs(point) as inner:
			code, stdout, err = restore(tmp_path, capsys, what, *argv)
			assert code == 0, (code, stdout, err)
			assert shot(target) == shot(os.path.join(rv.list_versions(job.job_vault)[0].path, 'proj'))
			assert where == 'below_a_disk_of_the_pool' or os.path.isfile(os.path.join(inner.folder, 'deep', 'x.txt'))


def markers_on_disks(monkeypatch, fake_pool, at, picks=None):
	'''
	Where the stand-in pool at at, which keeps every file and folder in its view alone, keeps a restore's marker, as mergerfs 2.42.0 does (read from its
	fuse_mkdir.cpp and fuse_rename.cpp, not run on one; the marker itself is made by create, whose source was not read: taken to place a new file as mkdir places
	a folder): written through the pool it goes to the disk picks() gives (or the disks: no create policy of mergerfs makes a file on more than one), or to the first listed, in its folders
	there, and the rename takes the name off each other listed disk; written on a disk's own place it is that disk's. The pool shows the first listed disk's:
	the function returned shows it anew.
	'''
	pool, write, copy, remove, folders, name = os.path.realpath(at), rv.write_restore_marker, shutil.copy2, os.unlink, set(), rv.RESTORE_MARKER_NAME

	def listed():
		return [os.path.realpath(disk) for disk in fake_pool.pools[pool]]

	def show():
		for rel in folders:
			view = os.path.normpath(os.path.join(pool, rel, name))
			if os.path.realpath(os.path.dirname(view)) != os.path.dirname(view):
				continue
			held = [place for disk in listed() if os.path.lexists(place := os.path.join(disk, rel, name))]
			if held:
				copy(held[0], view)
			elif os.path.lexists(view):
				remove(view)

	def writing(folder, *args, **kwargs):
		if not (folder + '/').startswith(pool + '/'):
			write(folder, *args, **kwargs)
		else:
			rel, disks = os.path.relpath(os.path.realpath(folder), pool), listed()
			picked = picks() if picks else disks[0]
			picked = [os.path.realpath(disk) for disk in ([picked] if isinstance(picked, str) else picked)]
			for disk in picked:
				os.makedirs(os.path.join(disk, rel), 0o700, exist_ok=True)
				write(os.path.join(disk, rel), *args, **kwargs)
			for other in disks:
				if other not in picked and os.path.lexists(os.path.join(other, rel, name)):
					remove(os.path.join(other, rel, name))
			folders.add(rel)
		show()
		return os.path.join(folder, name)
	monkeypatch.setattr(rv, 'write_restore_marker', writing)
	return show


def taken_out(disk, show):
	'''The disk that came back is out again, and the pool shows what it did before it came, its marker as the listed disks hold it.'''
	covered = os.path.join(os.path.dirname(disk.pool), 'covered-0')
	if os.path.isdir(covered):
		disk.real['unlink'](os.path.join(disk.pool, 'out'))
		disk.real['rename'](covered, os.path.join(disk.pool, 'out'))
	disk.real['rename'](disk.branch, disk.branch + '.gone')
	disk.is_back = False
	show()


def files_at(top):
	return {rel: what for rel, what in shot(top).items() if what != 'folder'}


def one_copy_fails(patched):
	command = rv.copy_command
	patched.setattr(rv, 'copy_command', lambda source, dest: ['false'] if source.endswith('f03.txt') else command(source, dest))


def stopped_after_a_batch(tmp_path, capsys, monkeypatch, disk, what, argv, copied = None):
	'''One run of the restore in batches of BATCH, the disk back once the first batch is in place: its output, once it failed. copied takes one entry a copy started.'''
	copy, copied = rv.cp_af_copy_path, [] if copied is None else copied

	def coming(*args, **kwargs):
		copied.append(True)
		if len(copied) == BATCH + 2:
			disk.back()
		return copy(*args, **kwargs)
	with monkeypatch.context() as patched:
		patched.setattr(rv, 'RESTORE_COPY_BATCH', BATCH)
		patched.setattr(rv, 'cp_af_copy_path', coming)
		code, stdout, err = restore(tmp_path, capsys, what, *argv)
	assert disk.is_back and code == rv.EXIT_COMMAND_FAILED, stdout
	return stdout


def goes_on_with_the_first_batch_kept(job, tmp_path, capsys, what, argv, target, below):
	code, stdout, err = restore(tmp_path, capsys, what, *argv)
	assert (code, failed_lines(stdout)) == (0, []) and f'keeping {BATCH} already there' in stdout, stdout + err
	assert shot(target) == shot(os.path.join(rv.list_versions(job.job_vault)[0].path, below))


@pytest.mark.unit
@pytest.mark.parametrize('came', ['added', 'mounted_back'])
@pytest.mark.parametrize('form', ['a_destination', 'the_whole_job'])
def test_once_a_late_disk_is_out_again_the_restore_goes_on_from_its_marker(form, came, job, tmp_path, capsys, monkeypatch, fake_pool, other_filesystem):
	# FAILS on a draft of round 0.56.4, whose run again is refused: the marker it wrote again after the stop went to the disk that came, and was out with it. The marker stays on
	# the disk that holds it
	backed_up_tree(job)
	what, argv, target, pool, branch = a_pool_with_a_disk_out(form, job, tmp_path, fake_pool, other_filesystem)
	listed = fake_pool.pools[os.path.realpath(pool)]
	one = next(disk for disk in listed if disk != branch)
	disk = DiskBack(monkeypatch, pool, branch, {}, False)
	if came == 'added':
		back = disk.back
		listed.remove(branch)
		disk.back = lambda: (back(), listed.append(branch))
	show = markers_on_disks(monkeypatch, fake_pool, pool, lambda: branch if disk.is_back else one)
	stdout = stopped_after_a_batch(tmp_path, capsys, monkeypatch, disk, what, argv)
	assert failed_lines(stdout)[-1] == joined_line('proj' if form == 'a_destination' else '.', branch), stdout
	below = 'out/proj' if form == 'a_destination' else ''
	assert os.path.lexists(os.path.join(one, below, rv.RESTORE_MARKER_NAME)) and shot(branch) == {}
	if came == 'added':
		listed.remove(branch)
	taken_out(disk, show)
	goes_on_with_the_first_batch_kept(job, tmp_path, capsys, what, argv, target, 'proj' if form == 'a_destination' else '')


@pytest.mark.unit
@pytest.mark.parametrize('new_files', ['to_the_disk_that_was_there', 'to_the_disk_that_came'])
@pytest.mark.parametrize('listed', ['listed_last', 'listed_first'])
@pytest.mark.parametrize('holds', ['empty', 'not_empty', 'not_empty_marked'])
def test_the_marker_stays_on_the_disk_that_holds_it(holds, listed, new_files, job, tmp_path, capsys, monkeypatch, fake_pool, other_filesystem):
	# a restore stops for a disk that comes back: the marker it writes again stays on the disk that holds it, and once that disk is out again the same restore goes
	# on there
	backed_up_tree(job)
	what, argv, target, pool, branch = a_pool_with_a_disk_out('a_destination', job, tmp_path, fake_pool, other_filesystem, listed == 'listed_first')
	one = next(disk for disk in fake_pool.pools[os.path.realpath(pool)] if disk != branch)
	home = os.path.join(pool, 'home')
	write_tree(os.path.join(home, 'proj'), {'f00.txt': 'its own', 'mine.txt': 'its own',
		**({rv.RESTORE_MARKER_NAME: '{"job": "another", "path": "", "version": "V9"}'} if holds == 'not_empty_marked' else {})})
	disk = DiskBack(monkeypatch, pool, branch, {} if holds == 'empty' else {'out': ('->', home)}, listed == 'listed_first')
	show = markers_on_disks(monkeypatch, fake_pool, pool, lambda: branch if disk.is_back and new_files == 'to_the_disk_that_came' else one)
	before = files_at(home)
	stopped_after_a_batch(tmp_path, capsys, monkeypatch, disk, what, argv)
	assert os.path.lexists(os.path.join(one, 'out', 'proj', rv.RESTORE_MARKER_NAME)) and files_at(home) == before and shot(branch) == disk.holds
	if holds != 'empty':
		code, stdout, err = restore(tmp_path, capsys, what, *argv)
		assert code != 0 and files_at(home) == before, stdout + err
	taken_out(disk, show)
	goes_on_with_the_first_batch_kept(job, tmp_path, capsys, what, argv, target, 'proj')


@pytest.mark.unit
def test_the_marker_in_which_accept_records_a_failed_sync_stays_on_the_disk_that_holds_it(job, tmp_path, capsys, monkeypatch, fake_pool, other_filesystem):
	# FAILS on a draft of round 0.56.4: the record goes to the disk that came, and with it out again the run again is refused
	backed_up_tree(job)
	what, argv, target, pool, branch = a_pool_with_a_disk_out('a_destination', job, tmp_path, fake_pool, other_filesystem)
	one = next(disk for disk in fake_pool.pools[os.path.realpath(pool)] if disk != branch)
	disk = DiskBack(monkeypatch, pool, branch, {}, False)
	show = markers_on_disks(monkeypatch, fake_pool, pool, lambda: branch if disk.is_back else one)
	with monkeypatch.context() as patched:
		one_copy_fails(patched)
		assert restore(tmp_path, capsys, what, *argv)[0] == rv.EXIT_COMMAND_FAILED
	look, looks = rv.restore_look, []

	def looking(*args):
		looks.append(True)
		if len(looks) == 2:
			disk.back()
		return look(*args)

	def failing(fd, path=None):
		raise OSError(errno.EIO, os.strerror(errno.EIO), path)
	with monkeypatch.context() as patched:
		patched.setattr(rv, 'RESTORE_COPY_BATCH', 1)
		patched.setattr(rv, 'restore_look', looking)
		patched.setattr(rv, 'syncfs_fd', failing)
		code, stdout, err = restore(tmp_path, capsys, what, *argv, '--accept')
	assert disk.is_back and code == rv.EXIT_COMMAND_FAILED and len(looks) == 2, stdout
	assert marker_of(os.path.join(one, 'out', 'proj')).get('recopy') == 'sync failed' and shot(branch) == {}
	taken_out(disk, show)
	code, stdout, err = restore(tmp_path, capsys, what, *argv)
	assert (code, failed_lines(stdout)) == (0, []), stdout + err
	assert shot(target) == shot(os.path.join(rv.list_versions(job.job_vault)[0].path, 'proj'))


@pytest.mark.unit
def test_the_marker_of_a_disk_taken_out_of_the_list_is_written_where_the_pool_shows_it(job, tmp_path, capsys, monkeypatch, fake_pool, other_filesystem):
	# pin, a draft of round 0.56.4 passes: the disk that holds the marker is taken out of the pool's list while the restore copies. Written on that disk alone, the failed sync's
	# record would be out of the pool's view and the run again refused: it goes through the pool, to a disk the pool still lists
	backed_up_tree(job)
	out, branches = pooled(tmp_path, fake_pool, {'one': ['one'], 'two': ['two']}, other_filesystem)
	pool, target = os.path.dirname(out), os.path.join(out, 'proj')
	show = markers_on_disks(monkeypatch, fake_pool, pool)

	def leaving():
		fake_pool.leave(pool, branches['one'])
		show()
	with monkeypatch.context() as patched:
		made = at_the_copy(patched, 2, leaving)
		code, stdout, err = restore(tmp_path, capsys, f'{job.monitor}/proj', out, '--version', '0')
	assert len(made) > 1 and code == rv.EXIT_COMMAND_FAILED and 'left the pool' in stdout, stdout
	assert marker_of(target).get('recopy') == 'sync failed'
	code, stdout, err = restore(tmp_path, capsys, f'{job.monitor}/proj', out, '--version', '0')
	assert (code, failed_lines(stdout)) == (0, []), stdout + err
	assert shot(target) == shot(os.path.join(rv.list_versions(job.job_vault)[0].path, 'proj'))


@pytest.mark.unit
@pytest.mark.parametrize('state', ['an_entry_failed', 'the_vault_may_be_incomplete', 'copying_everything_again'])
def test_a_disk_mounted_back_as_the_last_batch_goes_in_place_is_named(state, job, tmp_path, capsys, monkeypatch, fake_pool, other_filesystem):
	# FAILS on a draft of round 0.56.4, whose look after that batch stopped a walk that was whole: --accept was no longer offered [an_entry_failed, the_vault_may_be_incomplete], and a
	# run that copies everything again kept its record of that [copying_everything_again]. The disk is named once, by the look of the hand-over or, where none follows,
	# by one after the sync, and nothing else is changed by it
	backed_up_tree(job)
	what, argv, target, pool, branch = a_pool_with_a_disk_out('a_destination', job, tmp_path, fake_pool, other_filesystem)
	disk = DiskBack(monkeypatch, pool, branch, {}, False)
	failed = '1 failed: run the same restore again to retry them'
	if state == 'copying_everything_again':
		with monkeypatch.context() as patched:
			patched.setattr(rv, 'RESTORE_COPY_BATCH', BATCH)
			cut_after_two_batches(tmp_path, capsys, patched, target, what, argv)
	finish = rv.finish_restore_copies

	def finishing(pending, *rest):
		if pending and not disk.is_back:
			disk.back()
		return finish(pending, *rest)
	with monkeypatch.context() as patched:
		if state == 'an_entry_failed':
			one_copy_fails(patched)
			failed = '2 failed: run the same restore again to retry them'
		elif state == 'the_vault_may_be_incomplete':
			patched.setattr(rv, 'vault_pool_warning', lambda job_vault, state_dir=None, on_disks=None: VAULT_PROBLEM)
			failed = f'1 failed. The vault may be incomplete: {VAULT_PROBLEM}. So entries this run did not meet may be missing: run the same restore again once that is fixed, which goes on from here'
		patched.setattr(rv, 'finish_restore_copies', finishing)
		code, stdout, err = restore(tmp_path, capsys, what, *argv)
	assert disk.is_back and code == rv.EXIT_COMMAND_FAILED, stdout
	line = joined_line('proj', branch)
	assert failed_lines(stdout)[-1] == line and failed_lines(stdout).count(line) == 1 and err.splitlines().count(line) == 1, stdout + err
	assert f'{failed}, or again with --accept to keep the result as it is.' in stdout, stdout
	assert not {'unsynced', 'recopy'} & set(marker_of(target))
	code, stdout, err = restore(tmp_path, capsys, what, *argv)
	assert (code, failed_lines(stdout)) == (0, []) and 'already there' in stdout, stdout + err


@pytest.mark.unit
@pytest.mark.parametrize('state', ['an_entry_failed', 'the_vault_incomplete'])
def test_a_folder_found_moved_by_the_look_after_the_sync_is_to_be_back_before_the_run_again(state, job, tmp_path, capsys, monkeypatch):
	# FAILS where the line says to run the restore again at once, or says nothing of the vault: with an entry failed, or the vault incomplete, no hand-over follows, the
	# look after the sync finds the folder on another filesystem, and a run again before it is back would start afresh on what is there, or be refused
	backed_up_tree(job)
	out = destination(tmp_path)
	target = os.path.join(out, 'proj')
	synced, sync, moved = [], rv.sync_restore, rv.restore_moved

	def syncing(*args, **kwargs):
		done = sync(*args, **kwargs)
		synced.append(True)
		return done
	monkeypatch.setattr(rv, 'sync_restore', syncing)
	monkeypatch.setattr(rv, 'restore_moved', lambda *args: True if synced else moved(*args))
	if state == 'an_entry_failed':
		one_copy_fails(monkeypatch)
		says = f'1 failed: once {target} is on its own filesystem again, run the same restore again to retry them'
	else:
		monkeypatch.setattr(rv, 'vault_pool_warning', lambda job_vault, state_dir=None, on_disks=None: VAULT_PROBLEM)
		says = (f'The vault may be incomplete: {VAULT_PROBLEM}. So entries this run did not meet may be missing: once {target} is on its own filesystem again, '
			'run the same restore again once that is fixed')
	code, stdout, err = restore(tmp_path, capsys, f'{job.monitor}/proj', out, '--version', '0')
	assert code == rv.EXIT_COMMAND_FAILED and failed_lines(stdout)[-1] == filesystem_line(target), stdout
	assert says in stdout, stdout


@pytest.mark.unit
def test_a_signal_takes_every_copy_of_its_batch_away(job, tmp_path, capsys, monkeypatch, fake_pool, other_filesystem):
	# FAILS on a draft of round 0.56.4, which leaves some: a signal's stop takes each copy by its own name, as a look's stop does
	backed_up_tree(job)
	elsewhere = elsewhere_of(tmp_path)
	what, argv, target, pool, branch = a_pool_with_a_disk_out('a_destination', job, tmp_path, fake_pool, other_filesystem, True)
	disk = DiskBack(monkeypatch, pool, branch, {'out/proj/docs': ('->', elsewhere)}, True)
	copy = rv.cp_af_copy_path

	def coming(source, *args, **kwargs):
		if not disk.is_back and '/docs/' in source:
			disk.back()
		return copy(source, *args, **kwargs)

	def signalled(*args):
		raise KeyboardInterrupt
	monkeypatch.setattr(rv, 'cp_af_copy_path', coming)
	monkeypatch.setattr(rv, 'restore_look', signalled)
	code, stdout, err = restore(tmp_path, capsys, what, *argv)
	assert disk.is_back and code == rv.EXIT_COMMAND_FAILED, stdout + err
	assert partials(elsewhere) == [] and partials(target) == []


@pytest.mark.unit
@pytest.mark.parametrize('listed', ['listed_last', 'listed_first'])
@pytest.mark.parametrize('place', ['on_another_filesystem', 'on_a_known_filesystem'])
def test_a_disk_mounted_at_a_bare_mount_point_while_the_restore_ran_stops_it_at_the_next_look(place, listed, job, tmp_path, capsys, monkeypatch, fake_pool, other_filesystem):
	# FAILS on a draft of round 0.56.4, but listed first on a known filesystem: a listed disk is not mounted as the restore begins, its mount point a folder, and it is mounted while the
	# restore copies. The next look stops the restore, whatever filesystem the restore's folder on that disk is on, and the marker stays on the disk that holds it
	backed_up_tree(job)
	what, argv, target, pool, branch = a_pool_with_a_disk_out('a_destination', job, tmp_path, fake_pool, other_filesystem, listed == 'listed_first')
	one = next(disk for disk in fake_pool.pools[os.path.realpath(pool)] if disk != branch)
	home = os.path.join(pool if place == 'on_another_filesystem' else other_filesystem, 'home')
	write_tree(os.path.join(home, 'proj'), {'f00.txt': 'its own', 'mine.txt': 'its own', rv.RESTORE_MARKER_NAME: '{"job": "another", "path": "", "version": "V9"}'})
	# the disk has a filesystem of its own, as a real one has, another than its mount point's: a folder there, reached by a link at the branch
	own = tmp_path / 'own'
	own.mkdir()
	os.rmdir(branch)
	os.symlink(own, branch)
	disk = DiskBack(monkeypatch, pool, branch, {'out': ('->', home)}, listed == 'listed_first')
	os.mkdir(branch)
	back = disk.back

	def mounted():
		disk.real['rename'](branch, branch + '.bare')
		back()
	disk.back = mounted
	show = markers_on_disks(monkeypatch, fake_pool, pool, lambda: one)
	before = files_at(home)
	copies = []
	stdout = stopped_after_a_batch(tmp_path, capsys, monkeypatch, disk, what, argv, copies)
	moved = place == 'on_a_known_filesystem' and listed == 'listed_first'
	assert failed_lines(stdout) == [filesystem_line(target) if moved else unmounted_line(branch)], stdout
	# the look after the second batch stopped the walk: a sync at the walk's end alone fails with the same line, once every copy is made
	assert len(copies) == 2 * BATCH
	assert files_at(home) == before and shot(branch) == disk.holds and os.path.lexists(os.path.join(one, 'out', 'proj', rv.RESTORE_MARKER_NAME))
	taken_out(disk, show)
	os.rename(branch + '.bare', branch)
	code, stdout, err = restore(tmp_path, capsys, what, *argv)
	assert (code, failed_lines(stdout)) == (0, []), stdout + err
	assert shot(target) == shot(os.path.join(rv.list_versions(job.job_vault)[0].path, 'proj'))


@pytest.mark.unit
def test_a_run_again_whose_markers_disk_takes_no_write_moves_the_marker(job, tmp_path, capsys, monkeypatch, fake_pool, other_filesystem):
	# pin: passes on a draft of round 0.56.4. The disk that holds the marker is full at the run again. The marker its claim writes goes through the pool, to a disk with room, and the
	# restore ends. Written on the disk that holds it, as each one after the claim's is, it would not move, and no run again would start
	backed_up_tree(job)
	out, branches = pooled(tmp_path, fake_pool, {'one': ['one'], 'two': ['two']}, other_filesystem)
	pool, target, one = os.path.dirname(out), os.path.join(out, 'proj'), branches['one']
	full, picked, open_ = [], [one], os.open
	markers_on_disks(monkeypatch, fake_pool, pool, lambda: picked[0])

	def opening(path, flags, *args, **kwargs):
		if full and flags & os.O_CREAT and str(path).startswith(one + '/'):
			raise OSError(errno.ENOSPC, os.strerror(errno.ENOSPC), path)
		return open_(path, flags, *args, **kwargs)
	monkeypatch.setattr(os, 'open', opening)
	what, argv = f'{job.monitor}/proj', (out, '--version', '0')
	with monkeypatch.context() as patched:
		one_copy_fails(patched)
		assert restore(tmp_path, capsys, what, *argv)[0] == rv.EXIT_COMMAND_FAILED
	assert os.path.lexists(os.path.join(one, 'out', 'proj', rv.RESTORE_MARKER_NAME))
	# that disk is full now, so the pool puts new files on the other
	full.append(True)
	picked[0] = branches['two']
	code, stdout, err = restore(tmp_path, capsys, what, *argv)
	assert (code, failed_lines(stdout)) == (0, []), stdout + err
	assert shot(target) == shot(os.path.join(rv.list_versions(job.job_vault)[0].path, 'proj'))


@pytest.mark.unit
def test_every_disk_that_holds_the_marker_gets_its_record(job, tmp_path, capsys, monkeypatch, fake_pool, other_filesystem):
	# pin: passes on a draft of round 0.56.4. Where two disks hold the marker, as one that 0.56.3 wrote anew on a disk that joined can leave them, each gets the record of a failed sync:
	# with one of them out, the pool shows the other's, which is to say the same
	backed_up_tree(job)
	out, branches = pooled(tmp_path, fake_pool, {'one': ['one'], 'two': ['two']}, other_filesystem)
	markers_on_disks(monkeypatch, fake_pool, os.path.dirname(out), lambda: list(branches.values()))

	def failing(fd, path=None):
		raise OSError(errno.EIO, os.strerror(errno.EIO), path)
	monkeypatch.setattr(rv, 'syncfs_fd', failing)
	code, stdout, err = restore(tmp_path, capsys, f'{job.monitor}/proj', out, '--version', '0')
	assert code == rv.EXIT_COMMAND_FAILED, stdout
	assert {name: marker_of(os.path.join(place, 'out', 'proj')).get('recopy') for name, place in branches.items()} == {'one': 'sync failed', 'two': 'sync failed'}


# other filesystems (the test VM): root, and a new one of each on a loop image, or served by this machine from an ext4 on one (SERVED, with what each takes)

SERVED = {'share': ('smbd', 'mount.cifs'), 'sshfs': ('sshfs', 'fusermount3', SFTP_SERVER), 'nfs': ('mount.nfs', 'exportfs')}


@contextlib.contextmanager
def a_new_filesystem(kind, folder):
	'''(where a new filesystem is mounted in folder, its SambaShare or None): kind of E1_PROBE_FILESYSTEMS or of SERVED. A skip names what this machine lacks.'''
	mkfs, fstype, size, options = E1_PROBE_FILESYSTEMS['ext4' if kind in SERVED else kind]
	lacking = missing('mount', 'umount', mkfs[0], *(['mount.ntfs-3g'] if kind == 'ntfs-3g' else SERVED.get(kind, ())), scratch=kind == 'share')
	if kind == 'nfs' and not nfs_serves():
		lacking.append('a running NFS server')
	if lacking:
		pytest.skip(f'needs {", ".join(lacking)}')
	# without that umask everything on NTFS shows as open to all, and a restore into it is refused
	with loop_filesystem(folder, kind, mkfs, fstype, size, 'umask=022' if kind.startswith('ntfs') else options) as at:
		mounted = os.path.join(folder, 'mounted')
		if kind == 'share':
			with SambaShare(at, mounted) as share:
				yield mounted, share
		elif kind in SERVED:
			with (sshfs_mount if kind == 'sshfs' else nfs_mount)(at, mounted):
				yield mounted, None
		else:
			if kind == 'ntfs3':
				# it shows its top folder open to all whatever the umask
				os.chmod(at, 0o755)
			yield at, None


def cut_at_its_first_copy(cut, tmp_path, capsys, *argv):
	'''A restore in a child that gets the signal cut once its first copy is made; how the child ended.'''
	pid = os.fork()
	if not pid:
		code, copy = 99, rv.cp_af_copy_path

		def copying(*args, **kwargs):
			done = copy(*args, **kwargs)
			rv.cp_af_copy_path = copy
			# queued, not made: signalled once its cp has ended, the child leaves what a cut run leaves, and no cp of its goes on
			wait_until(lambda: done.returncode is not None, message='the first copy goes on')
			os.kill(os.getpid(), cut)
			return done
		try:
			rv.cp_af_copy_path = copying
			code = restore(tmp_path, capsys, *argv)[0]
		finally:
			os._exit(code)
	return os.waitstatus_to_exitcode(os.waitpid(pid, 0)[1])


@pytest.mark.privileged
@pytest.mark.parametrize('cut', ['SIGINT', 'SIGKILL'])
@pytest.mark.parametrize('kind', ['exfat', 'share'])
def test_a_restore_cut_at_its_first_copy_is_whole_after_a_run_again_where_two_folders_are_one(kind, cut, job, tmp_path, capsys, monkeypatch):
	# FAILS on 0.56.4: FAILED proj/Sub/x: [Errno 2] ... (or proj/sub/y), exit 1. The run again is held at the second name of the one folder until the copy made at the first name waits there
	seed_monitor(job, {'proj/Sub/x': 'x', 'proj/sub/y': 'y'})
	run_backup(job)
	write_rule(job)
	make, met = rv.make_restore_folder, []

	def making(dest):
		reason = make(dest)
		if os.path.basename(dest) in ('Sub', 'sub'):
			met.append(dest)
			if len(met) == 2:
				wait_until(lambda: partials(dest), message='no copy waits')
		return reason
	wrong = []
	with a_new_filesystem(kind, tmp_path) as (at, _):
		for turn in range(8):
			out = os.path.join(at, f'out{turn}')
			os.mkdir(out)
			argv = f'{job.monitor}/proj', out, '--version', '0'
			assert cut_at_its_first_copy(getattr(signal, cut), tmp_path, capsys, *argv) == (rv.EXIT_COMMAND_FAILED if cut == 'SIGINT' else -signal.SIGKILL)
			# a killed run leaves its copy, in one of the two folders, for the run again to take; the block kept beside the marker, at the top, has a partial's name too
			assert cut == 'SIGINT' or [rel for rel in partials(out) if os.path.dirname(rel) != 'proj']
			met.clear()
			with monkeypatch.context() as patched:
				patched.setattr(rv, 'make_restore_folder', making)
				code, stdout, err = restore(tmp_path, capsys, *argv)
			# no copy left half made, nor the marker
			holds = {rel.casefold(): what for rel, what in shot(out).items()}
			if (len(met), code, holds) != (2, 0, {'proj': 'folder', 'proj/sub': 'folder', 'proj/sub/x': 'x', 'proj/sub/y': 'y'}):
				wrong.append((turn, len(met), code, holds, stdout, err))
	assert wrong == []


@pytest.mark.privileged
@pytest.mark.parametrize('kind', ['share', 'ext4', 'xfs', 'f2fs', 'exfat', 'ntfs3', 'ntfs-3g', 'sshfs', 'nfs'])
def test_a_read_only_file_restored_alone_keeps_its_mode_on_each_filesystem(kind, job, tmp_path, capsys, monkeypatch):
	# FAILS on 0.56.4 [share]: 0755 and hidden. On each other it leaves the mode it did, that of a copy that never had a second name. The rename is asked only where the copy keeps a mode that
	# nobody may write, and only a filesystem that has not that rename comes to the link after it
	a_file_to_restore_alone(job, tmp_path, 0o444)
	with a_new_filesystem(kind, tmp_path) as (at, share):
		out = os.path.join(at, 'out')
		target, plain = os.path.join(out, 'a.txt'), os.path.join(at, 'plain')
		os.mkdir(out)
		# exFAT and ntfs-3g keep another mode than the one asked for, without a word
		subprocess.run(['cp', '-a', os.path.join(rv.list_versions(job.job_vault)[0].path, 'a.txt'), plain])
		called = placed_by(monkeypatch, target)
		code, stdout, err = restore(tmp_path, capsys, f'{job.monitor}/a.txt', out, '--version', '0')
		if share is not None:
			# what the server holds, not what its client was told
			share.remount()
		assert (code, failed_lines(stdout)) == (0, []) and shot(out) == {'a.txt': 'a'}, stdout + err
		assert os.lstat(target).st_mode == os.lstat(plain).st_mode
		# exFAT and ntfs-3g keep no mode 0444, so the copy may be written there and goes by the link, which exFAT has not; NFS and an older sshfs have not the rename, a newer sshfs has
		asked = {'exfat': [['link', 'rename']], 'ntfs-3g': [['link']], 'sshfs': [['renameat2', 'link'], ['renameat2']], 'nfs': [['renameat2', 'link']]}.get(kind, [['renameat2']])
		assert called in asked
		if share is not None:
			# read-only (1), and not hidden (2)
			attributes = int.from_bytes(os.getxattr(target, 'user.cifs.dosattrib')[:4], 'little')
			assert (stat.S_IMODE(os.lstat(target).st_mode), attributes & 3) == (0o555, 1)


@pytest.mark.privileged
def test_a_name_in_another_case_made_on_the_server_once_the_copy_is_made_is_left_or_replaced(job, tmp_path, capsys, monkeypatch):
	# what a share does with a name this machine does not know of, printed for the gate's log: another machine makes A.TXT once the copy is made, and the folder is then listed here, after
	# which a recent kernel takes a.txt for missing while it holds that listing, and asks the server to replace. The other file is left and named, or replaced by the restored one; never
	# a mix of the two, and no hidden copy stays
	a_file_to_restore_alone(job, tmp_path, 0o444)
	with a_new_filesystem('share', tmp_path) as (at, share):
		out, copy = os.path.join(at, 'out'), rv.cp_af_copy_path
		os.mkdir(out)

		def copying(*args, **kwargs):
			done = copy(*args, **kwargs)
			wait_until(lambda: done.returncode is not None, message='the copy goes on')
			with open(os.path.join(share.backing, 'out', 'A.TXT'), 'w', encoding='utf-8') as f:
				f.write('mine')
			os.listdir(out)
			return done
		monkeypatch.setattr(rv, 'cp_af_copy_path', copying)
		called = placed_by(monkeypatch, os.path.join(out, 'a.txt'))
		code, stdout, err = restore(tmp_path, capsys, f'{job.monitor}/a.txt', out, '--version', '0')
		share.remount()
		print('A.TXT made on the server once the copy was made:', code, shot(out), file=sys.__stdout__, flush=True)
		holds = sorted((rel.casefold(), what) for rel, what in shot(out).items())
		assert called[:1] == ['renameat2'] and (code, holds) in ((rv.EXIT_COMMAND_FAILED, [('a.txt', 'mine')]), (0, [('a.txt', 'a')])), stdout + err


@pytest.mark.privileged
@needs_mergerfs
@needs_ext4
def test_a_read_only_file_restored_alone_onto_a_real_pool_goes_in_place_by_a_link(job, tmp_path, capsys, monkeypatch, off_the_root):  # noqa: F811
	# pin (0.56.4 alike): no rename, which would take the name off every other disk, and one name in the end, on one disk
	a_file_to_restore_alone(job, tmp_path, 0o444)
	at = str(tmp_path / 'pool')
	with a_real_pool_of_folders(at, 'pfrd', False, off_the_root) as (_, branches):
		out = os.path.join(at, 'out')
		target = os.path.join(out, 'a.txt')
		os.mkdir(out)
		called = placed_by(monkeypatch, target)
		code, stdout, err = restore(tmp_path, capsys, f'{job.monitor}/a.txt', out, '--version', '0')
		assert (code, failed_lines(stdout), called) == (0, [], ['link']), stdout + err
		assert [files for files in map(files_at, branches) if files] == [{'out/a.txt': 'a'}]
		assert stat.S_IMODE(os.lstat(target).st_mode) == 0o444
