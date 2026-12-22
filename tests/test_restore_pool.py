'''
Round 9, Task 6: restore and history warn on stderr, and exit 1, while a disk of the vault's pool is missing. Round 0.56 removed the 0.54
prune whose temporaries a restore of a folder passed over, and its five tests: these three run on a design R vault made by do_backup().
'''
import ctypes
import errno
import json
import os
import re
import shlex
import shutil
import stat
from collections import OrderedDict
import pytest
import reverberator as rv
from tests.harness import create_job, event_entry, fstab_escape, recording_renames, run_backup, seed_monitor, write_fstab, write_rule, write_tree
from tests.test_restore import tree

pytestmark = pytest.mark.unit

# fnmatch(3), as mergerfs matches the names its list's `-` edit is given (ShownPool.run_command_of())
LIBC = ctypes.CDLL(None)


@pytest.fixture(autouse=True)
def _fast(poll_fast):
	return poll_fast


@pytest.fixture(autouse=True)
def _as_a_command(monkeypatch):
	# the looks these tests make as commands (history, restore, and the restore's direct look, rv.refuse_pool_split()) run where
	# POOL_BRANCHES, the daemon's record of the disks each pool mount has listed, is None, as do the setup backups made in this process
	# (only run_daemon() sets it, start_pool_record()): a command's look neither feeds nor asks a record. tests/conftest.py gives each test a
	# fresh record, as the daemon's own, which the restore's look would then feed and ask where a command's does not (pool_state()'s record)
	monkeypatch.setattr(rv, 'POOL_BRANCHES', None)


def two_versions(job, tree=None):
	'''V1, a backup of a change to keep, holds the tree; V0 links d (and the rest) forward to V1's.'''
	seed_monitor(job, {'d/a': 'alpha', 'keep': 'k0'} if tree is None else tree)
	run_backup(job)
	write(job, 'keep', 'k1')
	run_backup(job, OrderedDict([event_entry(job, 'keep', 'modify')]))
	v0, v1 = rv.list_versions(job.job_vault)
	assert os.path.islink(os.path.join(v0.path, 'd')) and not os.path.islink(os.path.join(v1.path, 'd'))
	return v0, v1


def write(job, rel, content):
	with open(os.path.join(job.monitor, rel), 'w', encoding='utf-8') as f:
		f.write(content)


def command(tmp_path, capsys, *argv):
	# what building the vault logged is not the command's output
	capsys.readouterr()
	code = rv.run_command([*argv, '--rule', str(tmp_path / 'rule.tsv'), '--state_dir', str(tmp_path / 'state')])
	out = capsys.readouterr()
	return code, out.out, out.err


def restored_names(dest):
	return sorted(os.path.relpath(os.path.join(top, name), dest) for top, folders, names in os.walk(dest) for name in folders + names)


def pooled_job(tmp_path, fake_pool):
	job = create_job(str(tmp_path))
	write_rule(job)
	a, b = fake_pool.add(job.vault, ['a', 'b'])
	two_versions(job)
	return job, a


def test_history_warns_and_exits_1_when_a_vault_disk_is_missing(tmp_path, fake_pool, capsys):
	job, a = pooled_job(tmp_path, fake_pool)
	fake_pool.drop(a)
	code, out, err = command(tmp_path, capsys, 'history', os.path.join(job.monitor, 'keep'))
	assert 'V1' in out and 'modified' in out
	assert err == f'Warning: disk {a} of pool {job.vault} is not mounted: {job.job_vault} may be incomplete\n'
	assert code == 1


def test_restore_runs_warns_and_exits_1_when_a_vault_disk_is_missing(tmp_path, fake_pool, capsys):
	job, a = pooled_job(tmp_path, fake_pool)
	fake_pool.drop(a)
	dest = tmp_path / 'out'
	dest.mkdir()
	code, out, err = command(tmp_path, capsys, 'restore', '--version', '1', os.path.join(job.monitor, 'keep'), str(dest))
	assert open(dest / 'keep').read() == 'k1'
	warning = f'Warning: disk {a} of pool {job.vault} is not mounted: {job.job_vault} may be incomplete'
	assert err.count(warning) == 1
	assert code == 1


def test_commands_off_any_pool_print_no_warning(tmp_path, capsys):
	job = create_job(str(tmp_path))
	write_rule(job)
	two_versions(job)
	code, out, err = command(tmp_path, capsys, 'history', os.path.join(job.monitor, 'keep'))
	assert (code, err) == (0, '')
	assert 'V1' in out and 'modified' in out


# ---- round 0.56.2, spec section 5: restore --in-place asks the target's mergerfs pool before it moves a folder aside (until round 0.56.3 anything
# but a regular file). On a pool whose rename policy picks one disk (func.rename=epmfs, say), or with a disk of it read-only, the move aside of a
# folder with parts on two disks moves the other disks' parts and answers done (Task 2 item 2's run in the test VM, 2026-12-17, mergerfs 2.42.0,
# func.rename=epmfs over two disks: 0.56.1 then said "taken meanwhile", and with category.action set to epall after that split, its run again moved
# the rest aside under a second name, two folders, neither whole; a remounted read-only disk's split was run for the daemon's own renames, round
# 0.56's VM gate, and a disk listed RO is passed over by mergerfs's docs; a disk not mounted shows none of its part through the pool, so the move
# takes the other disks' parts alone: reasoned, not run). The look (refuse_pool_split(), from round 0.56.3 before a version is picked too) asks first
# whether a disk is mounted at the target's own place on a disk of the pool, then what the job vault's wait asks of the target's path: the pool's
# problem, pool_state()'s with vault (a disk not mounted, failed or read-only holding part, a branch list, the modes or a branch that cannot be
# read), fstab that cannot be read (what it names is refuse_hidden_restore()'s from round 0.56.3), and category.action's, read and judged as the
# wait does; the refusal prints the wait's reason in one frame, before anything is moved. It does not ask the create policy or the daemon's record
# of a pool's disks, and it goes on where the mount table cannot be read (no pool is named) and where a mergerfs gives no modes, to the restore's
# next step. Off a pool test_in_place_folder_taken_right_after_the_move_aside (tests/test_restore_in_place.py) pins 0.56.1's text of that step

def in_place_on_the_pool(job, fake_pool, fstype='xfs', folder='proj'):
	'''
	V0 of <folder>/a.txt and <folder>/b.txt, then a.txt changed and new.txt made; after the backup the monitored folder is made a stand-in
	pool of disks a and b (of fstype xfs or f2fs, as tests/test_pool_detection.py and tests/test_vault_disk.py give FakePool.add() one), the
	folder's parts put on the disks as the first of Task 2 item 2's four scenarios had them: a.txt on a, b.txt and new.txt on b (pfrd put
	new.txt on either disk in the others; FakePool has no union: its view, the monitored folder itself, holds all three, as written through
	the pool). Returns the disks' real paths a and b, and the target as the restore builds it, on its folder's real path.
	'''
	seed_monitor(job, {f'{folder}/a.txt': 'a-v0', f'{folder}/b.txt': 'b-v0'})
	run_backup(job)
	write_rule(job)
	write(job, f'{folder}/a.txt', 'a-now')
	write(job, f'{folder}/new.txt', 'new-now')
	a, b = fake_pool.add(job.monitor, ['a', 'b'], fstype=fstype)
	for disk, names in ((a, ['a.txt']), (b, ['b.txt', 'new.txt'])):
		os.makedirs(os.path.join(disk, folder))
		for name in names:
			shutil.copy2(os.path.join(job.monitor, folder, name), os.path.join(disk, folder, name))
	return a, b, os.path.join(os.path.realpath(job.monitor), folder)


def moved_aside(target):
	'''The paths a restore in place moved target aside to, beside it.'''
	folder, name = os.path.split(target)
	return sorted(os.path.join(folder, entry) for entry in os.listdir(folder) if entry.startswith(name + '.before-restore-'))


def in_place(job, tmp_path, capsys, rel='proj'):
	return command(tmp_path, capsys, 'restore', os.path.join(job.monitor, rel), '--in-place', '--version', '0')


# what was there, as the pool shows it and on each disk
THERE = {'a.txt': 'a-now', 'b.txt': 'b-v0', 'new.txt': 'new-now'}


def untouched_parts(a, b, target, folder='proj'):
	'''Nothing was moved: the folder whole in the pool's view, each disk's part under the folder's name, no aside anywhere.'''
	assert tree(target) == THERE
	assert tree(os.path.join(a, folder)) == {'a.txt': 'a-now'} and tree(os.path.join(b, folder)) == {'b.txt': 'b-v0', 'new.txt': 'new-now'}
	assert moved_aside(target) == [] and not [name for disk in (a, b) for top, folders, names in os.walk(disk) for name in folders + names
		if '.before-restore-' in name]


def restored_whole(job, tmp_path, capsys, fake_pool, monkeypatch, a, b, target):
	'''
	The pool set right: the same restore, the stand-in moving each disk's part aside as mergerfs does under epall, exits 0 with one folder moved
	aside holding all of what was there (Task 2 item 2's run: epall before the first restore).
	'''
	with monkeypatch.context() as patched:
		recording_renames(patched, job.monitor, [a, b], through='disks')
		code, out, err = in_place(job, tmp_path, capsys)
	assert (code, err) == (0, ''), (code, out, err)
	[aside] = moved_aside(target)
	assert out.splitlines()[0] == f'Moved {target} aside to {aside}'
	assert tree(aside) == THERE
	assert tree(os.path.join(a, os.path.basename(aside))) == {'a.txt': 'a-now'} and tree(os.path.join(b, os.path.basename(aside))) == {'b.txt': 'b-v0', 'new.txt': 'new-now'}
	assert tree(target) == {'a.txt': 'a-v0', 'b.txt': 'b-v0'}


def refusal(target, pool, reason):
	'''
	The line a restore in place of target, a folder, on the mergerfs pool mounted at pool is refused with, where
	the job vault's wait would hold for its path: reason, the wait's own text, in one frame, whose ending holds whether or not the reason gives
	a way out.
	'''
	return (f"{target} is on mergerfs pool {pool}, where moving it aside could leave part of it behind. The problem, as the job vault's wait "
		f'words it: {reason}. Nothing was moved; once that is put right, run the restore again\n')


def unreadable_fstab_line():
	'''The one line a restore says, going on, where fstab (a folder here, EISDIR) cannot be read.'''
	return (f'Warning: {rv.FSTAB_PATH} cannot be read ({os.strerror(errno.EISDIR)}), so whether a disk it names is missing cannot be told\n')


def policies_reason(pool, actions, erofs=False):
	'''The job vault wait's reason where the pool's action policies are actions (erofs: the one that is no all or epall refuses a change, where another acts on one disk).'''
	way_out = (f"setfattr -n user.mergerfs.category.action -v epall {pool}/.mergerfs, and category.action=epall in the pool's mount options, "
		"after any func. option of that category; epall is mergerfs's default")
	acts = 'a rename, a link, a removal, or a change of a mode, an owner, times or extended attributes'
	if erofs:
		return f'the action policies of pool {pool} are {actions}, and erofs refuses {acts} where it is set: waiting for it ({way_out})'
	return f"the action policies of pool {pool} are {actions}, of which one may act on a folder's part on one disk only ({acts}): waiting for it ({way_out})"


def action_policies_refusal(target, pool, actions, erofs=False):
	'''The refusal of a folder's move aside where the pool's action policies are actions (policies_reason()).'''
	return refusal(target, pool, policies_reason(pool, actions, erofs))


def read_only_refusal(target, pool, disk, branch=True):
	'''The refusal where disk, a branch of the pool's list (branch) or a disk mounted below one, is read-only and holds part of target.'''
	way_out = (f"mount -o remount,rw {disk}, or its mode set back to RW in user.mergerfs.branches; an NTFS disk that Windows left hibernated is "
		"mounted read-only: end the hibernation, or take the disk out of the pool's list and mount the pool again" if branch else
		f'mount -o remount,rw {disk}; an NTFS disk that Windows left hibernated is mounted read-only: end the hibernation')
	return refusal(target, pool, f'disk {disk} of pool {pool} is read-only and holds part of {target}: waiting for it to be writable ({way_out})')


@pytest.mark.parametrize('actions, erofs', [('epall,epmfs', False), ('erofs', True)], ids=['acts on one disk', 'erofs refuses'])
def test_in_place_onto_a_pool_whose_action_policy_is_not_all_or_epall_is_refused_before_the_move(actions, erofs, job, tmp_path, capsys, fake_pool, monkeypatch):
	# FAILS: 0.56.1 moves one disk's part aside and says '<target> was taken meanwhile, ...', and its 9e8215c successor said so after the move,
	# with the long line (the stand-in splits the rename in both cases, as epmfs does; a real erofs refuses the rename with EROFS, pool-P1, which
	# 0.56.1 prints as its own error); 907c45d's frame ended "put the pool right as that says". A folder with parts on both disks restored
	# --in-place: exit 1 with the wait's reason for the policies in the frame, no rename through the pool, every part where it was. Then the
	# policies set to epall, the restore's run again exits 0 with one folder moved aside holding all
	a, b, target = in_place_on_the_pool(job, fake_pool)
	pool = os.path.realpath(job.monitor)
	fake_pool.set_option(job.monitor, 'category.action', actions)
	with monkeypatch.context() as patched:
		_, through = recording_renames(patched, job.monitor, [a, b], through='one disk')
		code, out, err = in_place(job, tmp_path, capsys)
	assert err == action_policies_refusal(target, pool, actions, erofs)
	assert (code, out) == (rv.EXIT_COMMAND_FAILED, '')
	assert through == []
	untouched_parts(a, b, target)
	fake_pool.set_option(job.monitor, 'category.action', 'epall')
	restored_whole(job, tmp_path, capsys, fake_pool, monkeypatch, a, b, target)


@pytest.mark.parametrize('how', ['mount', 'mode'])
def test_in_place_onto_a_pool_with_a_read_only_disk_is_refused_before_the_move(how, job, tmp_path, capsys, fake_pool, monkeypatch):
	# FAILS: 9e8215c moves disk a's part aside (the stand-in splits as a read-only disk does) and says the long line after it, naming no disk;
	# 4676cfa refuses with a text of its own, and 907c45d with the frame's old ending ("put the pool right as that says").
	# Disk b, which holds part of the folder, read-only by its mount (statvfs's ST_RDONLY) or by its mode RO in the pool's branch list: exit 1
	# with the wait's reason for b in the frame, no rename through the pool, every part where it was. Then b writable again, the same restore
	# exits 0 with one folder moved aside holding all
	a, b, target = in_place_on_the_pool(job, fake_pool)
	pool = os.path.realpath(job.monitor)
	if how == 'mount':
		fake_pool.set_read_only(b)
	else:
		fake_pool.set_mode(job.monitor, b, 'RO')
	with monkeypatch.context() as patched:
		_, through = recording_renames(patched, job.monitor, [a, b], through='one disk')
		code, out, err = in_place(job, tmp_path, capsys)
	assert err == read_only_refusal(target, pool, b)
	assert (code, out) == (rv.EXIT_COMMAND_FAILED, '')
	assert through == []
	untouched_parts(a, b, target)
	if how == 'mount':
		fake_pool.set_read_only(b, False)
	else:
		fake_pool.set_mode(job.monitor, b, 'RW')
	restored_whole(job, tmp_path, capsys, fake_pool, monkeypatch, a, b, target)


def test_in_place_onto_a_pool_with_a_read_only_disk_nested_below_a_branch_names_that_disk(job, tmp_path, capsys, fake_pool, monkeypatch):
	# FAILS: on 907c45d at the frame's old ending ("put the pool right as that says"); on 9e8215c as the one above. The folder is proj/sub, and
	# the disk holding its part on branch b is a disk of its own mounted at b/proj, above the folder's place (the mount table names it; no fstab
	# is written), read-only, where b's own mount is writable: the pool's list does not name it, so the way out is its remount alone, and the
	# hibernation (the wait's text for such a disk). Then that disk writable again, the same restore exits 0 with one folder moved aside holding
	# all. (A disk mounted at the folder's own place is refused for the mount point first, read-only or not:
	# test_in_place_onto_a_pool_with_a_disk_mounted_at_the_folders_own_place_is_refused_before_the_move)
	a, b, target = in_place_on_the_pool(job, fake_pool, folder='proj/sub')
	pool = os.path.realpath(job.monitor)
	nested = fake_pool.add_mount(os.path.join(b, 'proj'))
	fake_pool.set_read_only(nested)
	with monkeypatch.context() as patched:
		_, through = recording_renames(patched, job.monitor, [a, b], through='one disk')
		code, out, err = in_place(job, tmp_path, capsys, 'proj/sub')
	assert err == read_only_refusal(target, pool, nested, branch=False)
	assert (code, out) == (rv.EXIT_COMMAND_FAILED, '')
	assert through == []
	untouched_parts(a, b, target, 'proj/sub')
	fake_pool.set_read_only(nested, False)
	with monkeypatch.context() as patched:
		recording_renames(patched, job.monitor, [a, b], through='disks')
		code, out, err = in_place(job, tmp_path, capsys, 'proj/sub')
	assert (code, err) == (0, ''), (code, out, err)
	[aside] = moved_aside(target)
	assert out.splitlines()[0] == f'Moved {target} aside to {aside}'
	assert tree(aside) == THERE and tree(target) == {'a.txt': 'a-v0', 'b.txt': 'b-v0'}


def test_in_place_onto_a_pool_goes_on_where_nothing_is_read_only_or_split(job, tmp_path, capsys, fake_pool, monkeypatch):
	# a pin (passes on 9e8215c, as it must): a disk that holds no part of the folder is no reason to refuse, though it is read-only by its
	# mount and by its mode: the stand-in moves the one disk's part, and the restore goes on
	a, b, target = in_place_on_the_pool(job, fake_pool)
	shutil.rmtree(os.path.join(b, 'proj'))
	fake_pool.set_read_only(b)
	fake_pool.set_mode(job.monitor, b, 'RO')
	with monkeypatch.context() as patched:
		recording_renames(patched, job.monitor, [a, b], through='disks')
		code, out, err = in_place(job, tmp_path, capsys)
	assert (code, err) == (0, ''), (code, out, err)
	[aside] = moved_aside(target)
	assert out.splitlines()[0] == f'Moved {target} aside to {aside}'


def test_in_place_onto_a_pool_below_an_fstab_mount_point_that_is_not_mounted_is_refused_before_the_move(job, tmp_path, capsys, fake_pool, monkeypatch):
	# a pin of behaviour (Task 14's review, tests-restore-pool-2 1). fstab names pool/proj, a disk not mounted, and the target is pool/proj/sub, so
	# the point is ABOVE the target, where break_pool()'s case names the folder's own place: a pool's disks hold parts of the folder under their own
	# proj, which a bare mount point's folder would hide once the disk is mounted. Refused by the restore's first question (refuse_hidden_restore(),
	# round 0.56.3) with its text, before the move's look is reached: no rename through the pool, every part where it was; then fstab with no such
	# point, the same restore exits 0 with one folder moved aside holding all
	a, b, target = in_place_on_the_pool(job, fake_pool, folder='proj/sub')
	pool = os.path.realpath(job.monitor)
	place = os.path.join(pool, 'proj')
	write_fstab(place)
	with monkeypatch.context() as patched:
		_, through = recording_renames(patched, job.monitor, [a, b], through='one disk')
		code, out, err = in_place(job, tmp_path, capsys, 'proj/sub')
	assert err == hidden_text(target, place)
	assert (code, out) == (rv.EXIT_COMMAND_FAILED, '')
	assert through == []
	untouched_parts(a, b, target, 'proj/sub')
	os.remove(rv.FSTAB_PATH)
	with monkeypatch.context() as patched:
		recording_renames(patched, job.monitor, [a, b], through='disks')
		code, out, err = in_place(job, tmp_path, capsys, 'proj/sub')
	assert (code, err) == (0, ''), (code, out, err)
	[aside] = moved_aside(target)
	assert tree(aside) == THERE and tree(target) == {'a.txt': 'a-v0', 'b.txt': 'b-v0'}


def test_in_place_onto_a_pool_of_a_folder_wholly_on_one_disk_under_a_one_disk_action_policy_is_refused(job, tmp_path, capsys, fake_pool, monkeypatch):
	# a pin of behaviour (Task 14's review, tests-restore-pool-2 3, the re-review's O1: on 2086fe7 it fails at the refusal's frame alone, which
	# that review's commit changed, and passes in behaviour), the case spec section 5 keeps refused though its
	# rename would be whole: the folder's parts all sit on disk a, and category.action lists a policy that acts on one disk (epall,epmfs), so
	# the restore's own chmod, chown and times of the folder it makes face that policy: refused for the action policies, nothing moved; then
	# the policies set to epall, the same restore exits 0 with one folder moved aside holding all
	a, b, target = in_place_on_the_pool(job, fake_pool)
	shutil.rmtree(os.path.join(b, 'proj'))
	pool = os.path.realpath(job.monitor)
	fake_pool.set_option(job.monitor, 'category.action', 'epall,epmfs')
	with monkeypatch.context() as patched:
		_, through = recording_renames(patched, job.monitor, [a, b], through='one disk')
		code, out, err = in_place(job, tmp_path, capsys)
	assert err == action_policies_refusal(target, pool, 'epall,epmfs')
	assert (code, out) == (rv.EXIT_COMMAND_FAILED, '')
	assert through == [] and moved_aside(target) == [] and tree(target) == THERE and not os.path.lexists(os.path.join(b, 'proj'))
	fake_pool.set_option(job.monitor, 'category.action', 'epall')
	with monkeypatch.context() as patched:
		recording_renames(patched, job.monitor, [a, b], through='disks')
		code, out, err = in_place(job, tmp_path, capsys)
	assert (code, err) == (0, ''), (code, out, err)
	[aside] = moved_aside(target)
	assert out.splitlines()[0] == f'Moved {target} aside to {aside}'
	assert tree(aside) == THERE and tree(target) == {'a.txt': 'a-v0', 'b.txt': 'b-v0'}


def break_pool(how, fake_pool, broken, target, pool, b):
	'''
	The pool made one the job vault's wait holds for (disk b of the pool at pool, the one holding part of the folder, or the pool's own reads;
	broken, a MonkeyPatch the test undoes before the pool is put right): the lines a restore --in-place of target prints for it, the wait's reason in
	its frame but where the restore's first question refuses it (round 0.56.3), and what puts the pool right again.
	'''
	if how == 'disk not mounted':
		fake_pool.drop(b)
		return branches_text(target, pool, [b]), lambda: fake_pool.mount(b)
	if how in ('f2fs disk failed', 'disk cannot be read'):
		# an f2fs disk that stopped on an error stays mounted and answers statx, with its checkpoint's error flag set; an xfs one fails statx
		fake_pool.fail_disk(b)
		reason = (f'disk {b} of pool {pool} has failed: its f2fs checkpoint reports an error' if how == 'f2fs disk failed'
			else f'disk {b} of pool {pool} cannot be read: Input/output error')
		return refusal(target, pool, reason), lambda: fake_pool.recover(b)
	if how == 'branch list cannot be read':
		fake_pool.unreadable(pool)
		return refusal(target, pool, f'the disks of pool {pool} cannot be listed: Operation not supported'), lambda: fake_pool.unreadable_pools.pop(pool)
	if how == 'modes cannot be read':
		def failing(mount_point):
			raise OSError(errno.EIO, os.strerror(errno.EIO), mount_point)
		broken.setattr(rv, 'read_only_branches', failing)
		return refusal(target, pool, f'the modes of the disks of pool {pool} cannot be read: Input/output error'), lambda: None
	if how == 'branch cannot be looked at':
		kind_at = rv.kind_at
		def looking(path, *args, **kwargs):
			if os.fsdecode(path).startswith(b + '/'):
				raise PermissionError(errno.EACCES, os.strerror(errno.EACCES), path)
			return kind_at(path, *args, **kwargs)
		broken.setattr(rv, 'kind_at', looking)
		return refusal(target, pool, f'disk {b} of pool {pool} cannot be read: Permission denied'), lambda: None
	if how == "fstab names the folder's place":
		# a disk fstab names at the folder's own place in the pool's view (not under a disk of the pool), not mounted: the wait's first rule
		# (vault_disk_problem()), which pool_state() asks only of a point under a disk of the pool; from round 0.56.3 the restore's first question
		place = os.path.join(pool, 'proj')
		write_fstab(place)
		return hidden_text(target, place), lambda: os.remove(rv.FSTAB_PATH)
	if how == 'fstab cannot be read':
		os.makedirs(rv.FSTAB_PATH)
		return refusal(target, pool, f'{rv.FSTAB_PATH} cannot be read: {os.strerror(errno.EISDIR)}'), lambda: os.rmdir(rv.FSTAB_PATH)
	if how == 'category.action cannot be read':
		fake_pool.set_option(pool, 'category.action', errno.EIO)
		return (refusal(target, pool, f'the action policies of pool {pool} cannot be read: Input/output error'),
			lambda: fake_pool.set_option(pool, 'category.action', 'epall'))
	if how == 'category.action not answered':
		# a mergerfs too old for it answers ENODATA
		fake_pool.set_option(pool, 'category.action', errno.ENODATA)
		return (refusal(target, pool, f"pool {pool} does not answer category.action (a mergerfs too old for it), so whether a change takes every disk's part is not known: "
			'waiting'), lambda: fake_pool.set_option(pool, 'category.action', 'epall'))
	raise ValueError(how)


@pytest.mark.parametrize('how', ['disk not mounted', 'f2fs disk failed', 'disk cannot be read', 'branch list cannot be read', 'modes cannot be read',
	'branch cannot be looked at', "fstab names the folder's place", 'fstab cannot be read', 'category.action cannot be read', 'category.action not answered'])
def test_in_place_onto_a_pool_the_job_vault_wait_holds_for_is_refused_before_the_move(how, job, tmp_path, capsys, fake_pool, monkeypatch):
	# FAILS: [all] on 907c45d at the frame's old ending ("put the pool right as that says", where most of these reasons give no way out).
	# [fstab names the folder's place] 907c45d asks pool_state(), whose fstab rule takes only points under a disk of the pool, so it goes on:
	# the stand-in splits the move, and the restore writes under the bare mount point, hidden once the disk is mounted (reasoned, not run).
	# [the others] 4676cfa read only the read-only disks and the action policies it could read, and went on where pool_state() named a problem or
	# the policies could not be had: the stand-in splits as a pool does with a disk it passes over (or gives nothing of), 0.56.1's "taken
	# meanwhile" line follows after a move of the other disk's part, and (for a disk not mounted or failed, reasoned, not run) the hidden part
	# merges with the restored folder when the disk is back. The wait holds in each state, so the restore refuses with the wait's reason in the
	# frame, before the move: no rename through the pool, every part where it was; then the pool put right, the same restore exits 0, one aside
	# holding all. From round 0.56.3 [disk not mounted] and [fstab names the folder's place] are refused by the restore's first question, with its texts,
	# and [fstab cannot be read] before a version is picked, so without that question's line, which the look under the restore lock says
	a, b, target = in_place_on_the_pool(job, fake_pool, 'f2fs' if how == 'f2fs disk failed' else 'xfs')
	pool = os.path.realpath(job.monitor)
	with monkeypatch.context() as broken:
		expected, fix = break_pool(how, fake_pool, broken, target, pool, b)
		with monkeypatch.context() as patched:
			_, through = recording_renames(patched, job.monitor, [a, b], through='one disk')
			code, out, err = in_place(job, tmp_path, capsys)
	assert err == expected
	assert (code, out) == (rv.EXIT_COMMAND_FAILED, '')
	assert through == []
	untouched_parts(a, b, target)
	fix()
	restored_whole(job, tmp_path, capsys, fake_pool, monkeypatch, a, b, target)


@pytest.mark.parametrize('how', ['writable', 'read-only', 'listed as a disk of the pool', 'beside a one-disk action policy'])
def test_in_place_onto_a_pool_with_a_disk_mounted_at_the_folders_own_place_is_refused_before_the_move(how, job, tmp_path, capsys, fake_pool, monkeypatch):
	# A disk mounted at b/proj, the folder's own place on branch b: the move aside would take disk a's part and answer done (a mount point cannot
	# be renamed: EBUSY on b, reasoned from rename(2) and not run through mergerfs), the part on b staying under the name. Exit 1 with the line
	# naming the mount point, asked before the wait's reasons, as no pool put right moves a mount point; no rename through the pool, every part
	# where it was. The way out it names, a restore into a folder, exits 0. The line says "a mount point": a bind or a tmpfs mounted
	# there is refused alike, and the mount table does not tell them from a disk.
	# FAILS: [writable] on 907c45d at the text, which said "the mount point of a disk" (4676cfa, which refused only on a read-only disk holding
	# part and on the policies, went on).
	# FAILS: [read-only] on 907c45d, which asks the wait's reasons first: the read-only disk's, whose way out, a remount, leads to this refusal.
	# FAILS: [listed as a disk of the pool] on 907c45d, which leaves out a place that is a disk of the pool's list (meant for a pool's root, whose
	# places are its disks' roots), so it goes on where b/proj is itself listed: the stand-in moves disk a's part
	# [beside a one-disk action policy] a pin (Task 14's review, tests-restore-pool-2 2: passes on 2086fe7): the mount point's line is asked
	# before the action policies', which a pool set right (epall) would not clear, so the restore's way out is the one this line gives
	a, b, target = in_place_on_the_pool(job, fake_pool)
	pool = os.path.realpath(job.monitor)
	nested = fake_pool.add_mount(os.path.join(b, 'proj'))
	if how == 'read-only':
		fake_pool.set_read_only(nested)
	elif how == 'listed as a disk of the pool':
		fake_pool.come_back(job.monitor, nested)
	elif how == 'beside a one-disk action policy':
		fake_pool.set_option(job.monitor, 'category.action', 'epall,epmfs')
	with monkeypatch.context() as patched:
		_, through = recording_renames(patched, job.monitor, [a, b], through='one disk')
		code, out, err = in_place(job, tmp_path, capsys)
	assert err == (f'{target} is on mergerfs pool {pool}, where moving it aside could leave part of it behind: {nested} is a mount point, which '
		'cannot be moved aside. Nothing was moved; restore into a folder instead (give a destination in place of --in-place)\n')
	assert (code, out) == (rv.EXIT_COMMAND_FAILED, '')
	assert through == []
	untouched_parts(a, b, target)
	elsewhere = tmp_path / 'elsewhere'
	elsewhere.mkdir()
	code, out, err = command(tmp_path, capsys, 'restore', os.path.join(job.monitor, 'proj'), str(elsewhere), '--version', '0')
	assert (code, err) == (0, ''), (code, out, err)
	assert tree(elsewhere / 'proj') == {'a.txt': 'a-v0', 'b.txt': 'b-v0'}


def test_in_place_onto_a_pool_that_gives_no_modes_goes_on_and_meets_the_split_as_before(job, tmp_path, capsys, fake_pool, monkeypatch):
	# [Q75] a mergerfs that gives no user.mergerfs.branches: a disk read-only by its mode alone is not seen, by the wait either, so the look goes
	# on (FAILS on 9e8215c, which looks at the target after the move and says its long line). The stand-in splits as a read-only disk does, and
	# the restore's next step is 0.56.1's, the folder's mkdir, which never writes over a name that shows: its line, exit 1, disk a's part moved
	# aside and disk b's left under the target's name
	a, b, target = in_place_on_the_pool(job, fake_pool)
	fake_pool.set_mode(job.monitor, b, 'RO')
	fake_pool.set_mode(job.monitor, b, None)
	with monkeypatch.context() as patched:
		_, through = recording_renames(patched, job.monitor, [a, b], through='one disk')
		code, out, err = in_place(job, tmp_path, capsys)
	[aside] = moved_aside(target)
	assert through == [(target, aside)]
	assert (code, out) == (rv.EXIT_COMMAND_FAILED, f'Moved {target} aside to {aside}\n')
	assert err == f'{target} was taken meanwhile, right after what was there was moved aside to {aside}: nothing was restored; run the restore again to move that aside too\n'
	assert tree(os.path.join(a, os.path.basename(aside))) == {'a.txt': 'a-now'} and not os.path.lexists(os.path.join(a, 'proj'))
	assert tree(os.path.join(b, 'proj')) == {'b.txt': 'b-v0', 'new.txt': 'new-now'}


def test_a_restore_asks_no_pool_where_the_mount_table_cannot_be_read(job, tmp_path, capsys, fake_pool, monkeypatch):
	# a mount table that cannot be read names no pool, for every command (a command's pool warning says so): the look goes on, for a folder the
	# stand-in pool would refuse while the table reads (its action policies act on one disk). Asserts the refusal with the table read first, so
	# that it goes on after is the table's doing (an edit of the test of 907c45d, which asked of a folder on no pool). The look is made by a direct
	# call of rv.refuse_pool_split(), not through a restore: the restore's own path with an unreadable table is not run here
	a, b, target = in_place_on_the_pool(job, fake_pool)
	fake_pool.set_option(job.monitor, 'category.action', 'epall,epmfs')
	with pytest.raises(rv.CommandError, match='of which one may act on a folder'):
		rv.refuse_pool_split(target, True)
	def unreadable():
		raise OSError(errno.EIO, os.strerror(errno.EIO))
	monkeypatch.setattr(rv, 'read_mount_table', unreadable)
	rv.refuse_pool_split(target, True)


def test_in_place_of_a_file_on_a_pool_that_would_split_a_folder_asks_the_pool_nothing(job, tmp_path, capsys, fake_pool, monkeypatch):
	# a pin (passes on 9e8215c): a regular file sits whole on one disk, so its rename moves it or fails with its own error; a folder
	# alone is asked. Policies that act on one disk and a disk read-only, and the restore of proj/a.txt reads neither the
	# policies nor the modes (asserted: the option and mode reads); it still lists the pool's branches at its claim (the stand-in's list read,
	# fake_pool.reads), as any restore does, which is expected and not asserted
	a, b, target = in_place_on_the_pool(job, fake_pool)
	fake_pool.set_option(job.monitor, 'category.action', 'epall,epmfs')
	fake_pool.set_read_only(b)
	fake_pool.set_mode(job.monitor, b, 'RO')
	file = os.path.join(target, 'a.txt')
	before = (list(fake_pool.option_reads), fake_pool.mode_reads)
	with monkeypatch.context() as patched:
		recording_renames(patched, job.monitor, [a, b], through='disks')
		code, out, err = command(tmp_path, capsys, 'restore', os.path.join(job.monitor, 'proj', 'a.txt'), '--in-place', '--version', '0')
	assert (code, err) == (0, ''), (code, out, err)
	assert (list(fake_pool.option_reads), fake_pool.mode_reads) == before
	[aside] = moved_aside(file)
	assert out.splitlines()[0] == f'Moved {file} aside to {aside}'


# ---- round 0.56.3, spec D8: a restore asks first whether its files would land under a mount point whose disk is not mounted, on a pool or off
# (refuse_hidden_restore()): before a version is picked, after, and under the restore lock. With a listed disk of the pool not mounted 0.56.2 said it
# was done, its files in the bare mount point, hidden once the disk was back (run in the test VM, 2026-12-21, on default policies). Each refusal
# here changes nothing, and its way out is walked with the same restore to its end. The stand-in pool has no union: ShownPool makes its view what
# its listed disks hold between them, and what a restore writes lands in the view alone, so which disk a real pool picks is the VM's
# (tests/test_pool_writer.py)

V0_TREE = {'proj/a.txt': 'a-v0', 'proj/sub/b.txt': 'b-v0', 'keep.txt': 'k-v0'}
V0_LINK, LINK_NOW = '/nowhere-v0', '/nowhere-now'
PROJ_V0 = {'a.txt': 'a-v0', 'sub/': None, 'sub/b.txt': 'b-v0', 'link': ('->', V0_LINK)}
IN_PLACE = ('--in-place', '--version', '0')


def hidden_text(target, point):
	'''The line a restore to target is refused with where nothing is mounted at point, which fstab names.'''
	return (f'Not restoring to {target}: {point} is not mounted ({rv.FSTAB_PATH} names it), so what is restored would be hidden once it is. This run '
		f'changed nothing: mount it (or take its line out of {rv.FSTAB_PATH}, if that disk is gone for good) and run the restore again, or restore '
		'into a folder elsewhere\n')


def branches_text(target, pool, branches, named=None):
	'''
	The line a restore to target is refused with where the mergerfs pool mounted at pool lists branches (as listed), none on a mounted disk. named:
	the names as its command gives them, where they are not the names as listed (escaped for setfattr and for mergerfs).
	'''
	command = f"setfattr -n user.mergerfs.branches -v {shlex.quote('-' + ':'.join(named or branches))} {shlex.quote(pool + '/.mergerfs')}"
	if len(branches) > 1:
		return (f'Not restoring to {target}: mergerfs pool {pool} lists {", ".join(branches)}, where no disk is mounted (plain folders of the filesystem '
			'above them), so what is restored could land there, hidden once the disks are mounted. This run changed nothing: mount the disks; '
			"or, if the pool has another disk that takes new files (mode RW), take them out of the pool's list until the pool is mounted again "
			f'({command}) and run the restore again, but what the disks still hold of {target} shows again once they are back, beside what is restored or in '
			'place of it; or restore into a folder off the pool\n')
	return (f'Not restoring to {target}: mergerfs pool {pool} lists {branches[0]}, where no disk is mounted (a plain folder of the filesystem above '
		'it), so what is restored could land there, hidden once the disk is mounted. This run changed nothing: mount the disk; '
		"or, if the pool has another disk that takes new files (mode RW), take it out of the pool's list until the pool is mounted again "
		f'({command}) and run the restore again, but what the disk still holds of {target} shows again once it is back, beside what is restored or in '
		'place of it; or restore into a folder off the pool\n')


def emptied(folder):
	for entry in os.scandir(folder):
		shutil.rmtree(entry.path) if entry.is_dir(follow_symlinks=False) else os.unlink(entry.path)


def stamps(*tops):
	'''Every entry at and under tops by its path, with its inode, mode, size and mtime: equal before and after a restore that changed nothing.'''
	found = {}
	for top in tops:
		for path in [top] + [os.path.join(at, name) for at, folders, names in os.walk(top) for name in folders + names]:
			st = os.lstat(path)
			found[path] = (st.st_ino, st.st_mode, st.st_size, st.st_mtime_ns)
	return found


class ShownPool:
	'''
	A stand-in pool at a folder (by default the monitored one) over branches (FakePool.add()'s, a, b, ... their real paths in disks), whose view is
	rebuilt by show(): what the listed branches hold between them, the first listed that holds an entry showing it, as FakePool has no union.
	'''
	def __init__(self, fake_pool, at, branches, **kwargs):
		self.fake, self.pool = fake_pool, os.path.realpath(at)
		self.disks = fake_pool.add(at, branches, **kwargs)

	def hold(self, disk, tree, link=None):
		'''disk holds the entries of tree ({rel: text}, None a folder), and with link a symlink of that text at proj/link; the view shows them.'''
		write_tree(disk, tree)
		if link is not None:
			os.symlink(link, os.path.join(disk, 'proj', 'link'))
		self.show()

	def show(self):
		emptied(self.pool)
		for branch in map(os.path.realpath, self.fake.pools[self.pool]):
			for at, folders, names in os.walk(branch):
				for name in folders + names:
					held = os.path.join(at, name)
					shown = os.path.join(self.pool, os.path.relpath(held, branch))
					if os.path.lexists(shown):
						continue
					if os.path.isdir(held) and not os.path.islink(held):
						os.mkdir(shown)
						shutil.copystat(held, shown)
					else:
						shutil.copy2(held, shown, follow_symlinks=False)

	def unmount(self, disk, left=()):
		'''The disk of the branch disk goes, what it held with it: its bare mount point stays, holding the folders left alone.'''
		os.rename(disk, disk + '.held')
		for rel in ('', *left):
			os.mkdir(os.path.join(disk, rel))
		self.fake.drop(disk)
		self.show()

	def mount(self, disk):
		'''The disk unmount() took is back over its mount point, holding what it held.'''
		shutil.rmtree(disk)
		os.rename(disk + '.held', disk)
		self.fake.mount(disk)
		self.show()

	def run_command_of(self, refusal):
		r'''
		The setfattr a refusal prints in parentheses, run as each program it goes through reads it: the shell; setfattr, which stores a \\ of the value
		as \, a \" as ", and a \ with one to three octal digits as that byte (setfattr(1); run, attr 2.5.2); and mergerfs 2.42.0, which takes out of the
		list every branch whose name, as listed, one of the patterns given matches (src/branches.cpp, erase_fnmatch(): fnmatch(3) with no flags), a pattern
		that matches none saying nothing, and shows them no more.
		'''
		[command] = re.findall(r'\((setfattr [^)]*)\)', refusal)
		program, *options, control = shlex.split(command)
		assert (program, options[:-1], control) == ('setfattr', ['-n', 'user.mergerfs.branches', '-v'], os.path.join(self.pool, rv.MERGERFS_CONTROL_FILE))
		assert options[-1].startswith('-/'), options
		stored = re.sub(rb'\\(\\|"|[0-7]{1,3})', lambda found: bytes([int(found[1], 8)]) if found[1].isdigit() else found[1], os.fsencode(options[-1]))
		patterns = stored[1:].split(b':')
		listed = self.fake.pools[self.pool]
		listed[:] = [name for name in listed if all(LIBC.fnmatch(pattern, os.fsencode(name), 0) for pattern in patterns)]
		self.show()


def v0_of(job, tree=V0_TREE):
	'''V0 holding tree and the link proj/link, the job's rule written.'''
	seed_monitor(job, tree)
	os.symlink(V0_LINK, os.path.join(job.monitor, 'proj', 'link'))
	run_backup(job)
	write_rule(job)


def two_disks(job, fake_pool, **kwargs):
	'''
	V0 (v0_of()), then the monitored folder a pool of disks a and b holding what changed since: proj and out on both, proj/a.txt on a alone and
	proj/sub on b alone. (The ShownPool, a, b.)
	'''
	v0_of(job)
	pool = ShownPool(fake_pool, job.monitor, ['a', 'b'], **kwargs)
	a, b = pool.disks
	pool.hold(a, {'proj/a.txt': 'a-now', 'out/': None}, link=LINK_NOW)
	pool.hold(b, {'proj/sub/b.txt': 'b-now', 'out/': None})
	return pool, a, b


def restoring(job, tmp_path, capsys, *argv, patch=None):
	'''One run of restore *argv; with patch, (monkeypatch, the pool's folder, its disks), renames through the pool take every disk's part (epall).'''
	if patch is None:
		return command(tmp_path, capsys, 'restore', *argv)
	monkeypatch, pool, disks = patch
	with monkeypatch.context() as patched:
		recording_renames(patched, pool, disks, through='disks')
		return command(tmp_path, capsys, 'restore', *argv)


def refused(job, tmp_path, capsys, text, unchanged, *argv, patch=None):
	'''restore *argv is refused with text alone, exit 1, and nothing under unchanged, or in the vault, was touched.'''
	before = stamps(*unchanged, job.vault)
	code, out, err = restoring(job, tmp_path, capsys, *argv, patch=patch)
	assert (code, out, err) == (rv.EXIT_COMMAND_FAILED, '', text)
	assert stamps(*unchanged, job.vault) == before


def unfinished_at(job, folder):
	'''The folder an unfinished restore of proj from V0 made at folder: its marker and one of its files.'''
	os.makedirs(folder, 0o700)
	os.chmod(folder, 0o700)
	write_tree(folder, {'a.txt': 'a-v0'})
	[v0] = rv.list_versions(job.job_vault)
	rv.write_restore_marker(folder, job.job_name, 'proj', v0, made=True, new=True)


# each form of a restore onto the pool: the path restored and where it goes, below the pool, and the arguments after it (None: in place)
FORMS = {
	'a_destination': ('proj', 'out/proj', None),
	'a_file': ('proj/a.txt', 'proj/a.txt', IN_PLACE),
	'a_file_whose_name_is_gone': ('proj/a.txt', 'proj/a.txt', IN_PLACE),
	'a_folder': ('proj', 'proj', IN_PLACE),
	'a_link': ('proj/link', 'proj/link', IN_PLACE),
	'the_whole_job': ('', '', (*IN_PLACE, '--yes')),
	'accept': ('proj', 'out/proj', None),
	'picked_up': ('proj', 'out/proj', None),
	'a_file_whose_folder_was_on_that_disk': ('proj/sub/b.txt', 'proj/sub/b.txt', IN_PLACE),
}


def form_on(job, pool, disks, form):
	'''The pool's disks made what the form of FORMS meets: (the arguments of its restore, its target).'''
	rel, place, options = FORMS[form]
	if form == 'a_file_whose_name_is_gone':
		os.unlink(os.path.join(disks[0], rel))
	elif form == 'the_whole_job':
		for disk in disks:
			emptied(disk)
	elif form in ('accept', 'picked_up'):
		unfinished_at(job, os.path.join(disks[0], place))
	pool.show()
	path = os.path.join(job.monitor, rel) if rel else job.monitor
	argv = (path, *options) if options is not None else (path, os.path.join(job.monitor, 'out'), '--version', '0', *(['--accept'] if form == 'accept' else []))
	return argv, os.path.join(pool.pool, place) if place else pool.pool


def assert_restored(form, target):
	'''What the form of FORMS put at target, whole.'''
	if form == 'the_whole_job':
		assert tree(target) == {'proj/': None, 'keep.txt': 'k-v0', **{f'proj/{rel}': text for rel, text in PROJ_V0.items()}}
	elif form == 'accept':
		# what the unfinished restore had copied, kept as it is, its marker gone
		assert tree(target) == {'a.txt': 'a-v0'}
	elif form == 'a_link':
		assert os.readlink(target) == V0_LINK
	elif form in ('a_destination', 'a_folder', 'picked_up'):
		assert tree(target) == PROJ_V0
	else:
		with open(target, encoding='utf-8') as f:
			assert f.read() == V0_TREE[FORMS[form][0]]


@pytest.mark.parametrize('way', ['mounted_again', 'taken_out'])
@pytest.mark.parametrize('form', FORMS)
def test_a_restore_onto_a_pool_with_a_listed_disk_not_mounted_is_refused_and_each_way_out_ends_it(form, way, job, tmp_path, capsys, fake_pool, monkeypatch):
	# FAILS: 0.56.2 exits 0, its files able to land in b's bare mount point: [a_destination, a_file, a_file_whose_name_is_gone, the_whole_job, accept,
	# picked_up]; [a_folder, a_link] are refused by the move's own look, with its older text; [a_file_whose_folder_was_on_that_disk] exits 2,
	# telling to restore a folder that is on the disk that is out. Disk b of the pool not mounted, no fstab: each form refused with the
	# branches' text, nothing changed; b mounted again, or taken out of the list by the command as printed: the same restore exits 0, but for the file whose only
	# folder was on b, which with b taken out is told to restore that folder first, as before
	pool, a, b = two_disks(job, fake_pool)
	argv, target = form_on(job, pool, (a, b), form)
	patch = (monkeypatch, job.monitor, [a, b])
	pool.unmount(b)
	text = branches_text(target, pool.pool, [b])
	refused(job, tmp_path, capsys, text, (pool.pool, a, b), *argv, patch=patch)
	if way == 'mounted_again':
		pool.mount(b)
	else:
		pool.run_command_of(text)
		assert fake_pool.pools[pool.pool] == [a]
	code, out, err = restoring(job, tmp_path, capsys, *argv, patch=patch)
	if form == 'a_file_whose_folder_was_on_that_disk' and way == 'taken_out':
		assert (code, out, err) == (rv.EXIT_USAGE, '', f'Not restoring in place: {os.path.dirname(target)} is not a folder now; restore the folder it was in place first, or '
			'restore into a folder\n')
		return
	assert code == 0, (code, out, err)
	# the whole job says on stderr where it writes, as before
	assert err == '' if form != 'the_whole_job' else err.startswith(f'Restoring the whole job into {target}, on the filesystem mounted at {pool.pool} ')
	assert_restored(form, target)


@pytest.mark.parametrize('way', ['mounted', 'its_line_taken_out'])
@pytest.mark.parametrize('case', ['a_plain_disk', 'the_pool_itself_in_place', 'the_pool_itself_the_whole_job', 'a_point_in_the_pools_view', 'a_point_below_a_branch'])
def test_a_restore_whose_disk_or_pool_in_fstab_is_not_mounted_is_refused_until_it_is(case, way, job, tmp_path, capsys, fake_pool, monkeypatch):
	# FAILS: 0.56.2 exits 0 in each, its files under the bare mount point. fstab names a point at or above the target, nothing mounted there: a plain
	# disk (its line noauto: one plugged in by hand), the pool itself, a disk mounted inside the pool's view, or one below a disk of the pool at the
	# target's place on it. Refused with the point's text, nothing changed; mounted, or its line taken out of fstab as for a disk gone for good,
	# the same restore exits 0
	if case == 'a_plain_disk':
		v0_of(job)
		point = os.path.join(os.path.realpath(tmp_path), 'mnt', 'usb')
		os.makedirs(point)
		seen, patch = (point,), None
		argv, target = (os.path.join(job.monitor, 'proj'), point, '--version', '0'), os.path.join(point, 'proj')
	else:
		pool, a, b = two_disks(job, fake_pool)
		form = {'the_pool_itself_in_place': 'a_folder', 'the_pool_itself_the_whole_job': 'the_whole_job'}.get(case, 'a_file')
		argv, target = form_on(job, pool, (a, b), form)
		point = {'a_point_in_the_pools_view': os.path.join(pool.pool, 'proj'), 'a_point_below_a_branch': os.path.join(b, 'proj')}.get(case, pool.pool)
		seen, patch = (pool.pool, a, b), (monkeypatch, job.monitor, [a, b])
		if point == pool.pool:
			# its bare mount point holds nothing
			fake_pool.drop(pool.pool)
			emptied(pool.pool)
	if case == 'a_plain_disk':
		with open(rv.FSTAB_PATH, 'w', encoding='utf-8') as f:
			f.write(f'/dev/fake {fstab_escape(point)} xfs noauto 0 0\n')
	else:
		write_fstab(point)
	refused(job, tmp_path, capsys, hidden_text(target, point), seen, *argv, patch=patch)
	if way == 'its_line_taken_out':
		write_fstab()
	elif case.startswith('the_pool_itself'):
		fake_pool.mount(pool.pool)
		pool.show()
	else:
		fake_pool.add_mount(point)
	code, out, err = restoring(job, tmp_path, capsys, *argv, patch=patch)
	assert code == 0, (code, out, err)
	assert_restored('a_destination' if case == 'a_plain_disk' else form, target)


@pytest.mark.parametrize('where', ['off_a_pool', 'a_pool'])
def test_a_disk_mounted_by_hand_below_an_unmounted_point_takes_the_restore(where, job, tmp_path, capsys, fake_pool):
	# pin: goes on, as on 0.56.2. fstab names a point above everything, nothing mounted there, and a disk, or a pool and its two disks, are mounted by
	# hand below it: they hold what is written themselves, so nothing is hidden, where a job waits (docs/limitations.md, "A disk mounted by hand under
	# an unmounted fstab mount point waits")
	point = os.path.realpath(tmp_path)
	if where == 'off_a_pool':
		v0_of(job)
		dest = fake_pool.add_mount(os.path.join(point, 'mnt', 'usb'))
	else:
		pool, a, b = two_disks(job, fake_pool)
		dest = os.path.join(pool.pool, 'out')
	write_fstab(point)
	assert rv.unmounted_fstab_point(dest, rv.read_mount_table(), rv.fstab_mount_points(rv.read_mount_table())) == point
	code, out, err = restoring(job, tmp_path, capsys, os.path.join(job.monitor, 'proj'), dest, '--version', '0')
	assert (code, err) == (0, ''), (code, out, err)
	assert tree(os.path.join(dest, 'proj')) == PROJ_V0


def test_two_disks_out_are_named_in_one_command(job, tmp_path, capsys, fake_pool):
	# FAILS: 0.56.2 exits 0. Two of the pool's three disks not mounted, one with a space in its path: both named, and one command, its value quoted as a
	# shell needs it, takes both out; then the same restore exits 0. A folder off the pool takes the restore meanwhile, the third way out
	v0_of(job)
	pool = ShownPool(fake_pool, job.monitor, ['a', 'b', 'c c'])
	a, b, c = pool.disks
	pool.hold(a, {'proj/a.txt': 'a-now', 'out/': None})
	pool.unmount(b)
	pool.unmount(c)
	argv = (os.path.join(job.monitor, 'proj'), os.path.join(job.monitor, 'out'), '--version', '0')
	text = branches_text(os.path.join(pool.pool, 'out', 'proj'), pool.pool, [b, c])
	assert f"-v '-{b}:{c}' " in text
	refused(job, tmp_path, capsys, text, (pool.pool, a, b, c), *argv)
	elsewhere = tmp_path / 'elsewhere'
	elsewhere.mkdir()
	assert restoring(job, tmp_path, capsys, argv[0], str(elsewhere), '--version', '0')[::2] == (0, '')
	pool.run_command_of(text)
	assert fake_pool.pools[pool.pool] == [a]
	assert restoring(job, tmp_path, capsys, *argv)[::2] == (0, '')
	assert tree(os.path.join(pool.pool, 'out', 'proj')) == PROJ_V0


@pytest.mark.parametrize('form', ['a_destination', 'a_folder_in_place'])
def test_a_pool_that_lists_a_root_folder_on_purpose_is_refused_until_it_is_taken_out(form, job, tmp_path, capsys, fake_pool, monkeypatch):
	# FAILS: [a_destination] 0.56.2 exits 0; [a_folder_in_place] it refuses with the move's older text. A pool of a disk and a folder of the root filesystem
	# listed on purpose: nothing tells that folder from a bare mount point, so it is refused, wider than the harm, and its way out holds: taken out by the
	# command printed, the same restore exits 0, the folder's own part untouched; then it is listed again
	v0_of(job)
	disk = fake_pool.add_mount(str(tmp_path / 'mnt' / 'd1'))
	pool = ShownPool(fake_pool, job.monitor, [disk, str(tmp_path / 'srv' / 'media')], fstype=None)
	a, b = pool.disks
	pool.hold(a, {'proj/a.txt': 'a-now', 'out/': None}, link=LINK_NOW)
	pool.hold(b, {'proj/sub/b.txt': 'b-now', 'out/': None})
	argv, target = form_on(job, pool, (a, b), 'a_destination' if form == 'a_destination' else 'a_folder')
	patch = (monkeypatch, job.monitor, [a, b])
	text = branches_text(target, pool.pool, [b])
	refused(job, tmp_path, capsys, text, (pool.pool, a, b), *argv, patch=patch)
	pool.run_command_of(text)
	held = stamps(b)
	code, out, err = restoring(job, tmp_path, capsys, *argv, patch=(monkeypatch, job.monitor, [a]))
	assert (code, err) == (0, ''), (code, out, err)
	assert_restored('a_destination', target)
	fake_pool.come_back(job.monitor, b)
	assert fake_pool.pools[pool.pool] == [a, b] and stamps(b) == held


@pytest.mark.parametrize('where', ['at_the_targets_place', 'where_fstab_names_the_folders', 'beside_it'])
def test_a_disk_mounted_inside_a_listed_root_folder_takes_what_is_restored_there(where, job, tmp_path, capsys, fake_pool):
	# FAILS on 427c362: refused, "where no disk is mounted", which is false for what is written on a mounted disk, and "mount the disk" cannot be done. The
	# pool lists two plain folders of the root filesystem with a disk mounted at out in each, so what is restored into out lands on a mounted disk: exit 0,
	# fstab naming the folders or not, as a disk mounted by hand below such a point takes what is written. [beside_it] b's disk is mounted beside the
	# target's place, not at it: refused for b alone; taken out, the same restore exits 0
	v0_of(job)
	pool = ShownPool(fake_pool, job.monitor, [str(tmp_path / 'srv' / 'a'), str(tmp_path / 'srv' / 'b')], fstype=None)
	a, b = pool.disks
	fake_pool.add_mount(os.path.join(a, 'out'))
	fake_pool.add_mount(os.path.join(b, 'other' if where == 'beside_it' else 'out'))
	if where == 'where_fstab_names_the_folders':
		write_fstab(a, b)
	pool.show()
	target = os.path.join(pool.pool, 'out', 'proj')
	argv = (os.path.join(job.monitor, 'proj'), os.path.join(job.monitor, 'out'), '--version', '0')
	if where == 'beside_it':
		text = branches_text(target, pool.pool, [b])
		refused(job, tmp_path, capsys, text, (pool.pool, a, b), *argv)
		pool.run_command_of(text)
	code, out, err = restoring(job, tmp_path, capsys, *argv)
	assert (code, err) == (0, ''), (code, out, err)
	assert_restored('a_destination', target)


def test_a_branch_out_is_named_whatever_fstab_names_below_it(job, tmp_path, capsys, fake_pool):
	# FAILS on 427c362: the point's text, naming b/out alone, with no way out for the pool: that mount point was on the disk that is out, and with its line
	# taken out a second refusal named b. The branch itself comes first: its text and command; taken out, the same restore exits 0
	pool, a, b = two_disks(job, fake_pool)
	pool.unmount(b)
	write_fstab(a, b, os.path.join(b, 'out'))
	target = os.path.join(pool.pool, 'out', 'proj')
	argv = (os.path.join(job.monitor, 'proj'), os.path.join(job.monitor, 'out'), '--version', '0')
	text = branches_text(target, pool.pool, [b])
	refused(job, tmp_path, capsys, text, (pool.pool, a, b), *argv)
	pool.run_command_of(text)
	assert restoring(job, tmp_path, capsys, *argv)[::2] == (0, '')
	assert_restored('a_destination', target)


def test_a_branch_out_is_named_before_a_point_fstab_names_below_another(job, tmp_path, capsys, fake_pool):
	# pin, as on 427c362. fstab names out on disk a, nothing mounted there, and disk b is not mounted: the branches' text, its command naming b alone; b taken
	# out, the point's text; mounted, the same restore exits 0
	pool, a, b = two_disks(job, fake_pool)
	point = os.path.join(a, 'out')
	write_fstab(point)
	pool.unmount(b)
	target = os.path.join(pool.pool, 'out', 'proj')
	argv = (os.path.join(job.monitor, 'proj'), os.path.join(job.monitor, 'out'), '--version', '0')
	text = branches_text(target, pool.pool, [b])
	refused(job, tmp_path, capsys, text, (pool.pool, a, b), *argv)
	pool.run_command_of(text)
	refused(job, tmp_path, capsys, hidden_text(target, point), (pool.pool, a), *argv)
	fake_pool.add_mount(point)
	assert restoring(job, tmp_path, capsys, *argv)[::2] == (0, '')
	assert_restored('a_destination', target)


def test_a_branch_below_a_point_fstab_names_on_another_mounted_disk_is_refused(job, tmp_path, capsys, fake_pool):
	# pin, as on 427c362. fstab names a folder of the disk at big, above a listed folder, and nothing is mounted there: the listed folder is not on the root
	# filesystem, so fstab's point above it alone tells; mounted, the same restore exits 0
	v0_of(job)
	big = fake_pool.add_mount(str(tmp_path / 'mnt' / 'big'))
	usb = os.path.join(big, 'usb')
	disk = fake_pool.add_mount(str(tmp_path / 'mnt' / 'd1'))
	pool = ShownPool(fake_pool, job.monitor, [disk, os.path.join(usb, 'media')], fstype=None)
	a, b = pool.disks
	pool.hold(a, {'out/': None})
	write_fstab(usb)
	target = os.path.join(pool.pool, 'out', 'proj')
	argv = (os.path.join(job.monitor, 'proj'), os.path.join(job.monitor, 'out'), '--version', '0')
	refused(job, tmp_path, capsys, branches_text(target, pool.pool, [b]), (pool.pool, a, b), *argv)
	fake_pool.add_mount(usb)
	assert restoring(job, tmp_path, capsys, *argv)[::2] == (0, '')
	assert_restored('a_destination', target)


@pytest.mark.parametrize('pool_of', ['two_disks', 'a_disk_and_a_folder_of_a_disk_that_is_out', 'a_disk_and_an_nc_disk'])
def test_the_line_says_what_the_taking_out_needs_whatever_is_left(pool_of, job, tmp_path, capsys, fake_pool):
	# FAILS on 427c362, whose command took out every branch with a folder with no word of what that needs, and the restore then exits 2 ("is not a folder"); and
	# on 3cc989a, which counted the branches left: no command where none has a folder, and one with no word where an NC disk alone is left, on which no new
	# file lands (a cache pool, its fast disk out: the same restore then fails on the pool). The clause is there whatever is left, with what it needs, another
	# disk of mode RW, which these pools do not have; the way out is the disk mounted again: the same restore exits 0. [a_disk_and_a_folder_...] the other
	# branch is a folder of a disk that is out, gone with it: still listed, it takes nothing
	v0_of(job)
	d1 = fake_pool.add_mount(str(tmp_path / 'mnt' / 'd1'))
	d2 = fake_pool.add_mount(str(tmp_path / 'mnt' / 'd2'))
	pool = ShownPool(fake_pool, job.monitor, [d1, f'{d2}/media' if pool_of == 'a_disk_and_a_folder_of_a_disk_that_is_out' else d2], fstype=None)
	a, b = pool.disks
	pool.hold(a, {'out/': None})
	pool.hold(b, {'out/': None})
	out = [d1] if pool_of == 'a_disk_and_an_nc_disk' else [d1, d2]
	if pool_of == 'a_disk_and_an_nc_disk':
		fake_pool.set_mode(job.monitor, d2, 'NC')
	for disk in out:
		pool.unmount(disk)
	target = os.path.join(pool.pool, 'out', 'proj')
	argv = (os.path.join(job.monitor, 'proj'), os.path.join(job.monitor, 'out'), '--version', '0')
	named = [a, b] if pool_of == 'two_disks' else [a]
	refused(job, tmp_path, capsys, branches_text(target, pool.pool, named), (pool.pool, d1, d2), *argv)
	for disk in out:
		pool.mount(disk)
	code, stdout, err = restoring(job, tmp_path, capsys, *argv)
	assert (code, err) == (0, ''), (code, stdout, err)
	assert_restored('a_destination', target)


def test_a_pool_that_lists_the_root_filesystem_itself_goes_on(job, tmp_path, capsys, fake_pool):
	# FAILS on 3cc989a: refused, "lists /, where no disk is mounted (a plain folder of the filesystem above it)": / is its own parent folder, so it was taken
	# for a bare one. / is a mounted disk: on a pool of / and a disk, everything mounted, the restore exits 0. With the disk out, the line names the disk alone
	v0_of(job)
	disk = fake_pool.add_mount(str(tmp_path / 'mnt' / 'd1'))
	# not a ShownPool, whose view would be a copy of /
	fake_pool.add(job.monitor, ['/', disk], fstype=None)
	pool = os.path.realpath(job.monitor)
	os.mkdir(os.path.join(pool, 'out'))
	target = os.path.join(pool, 'out', 'proj')
	argv = (os.path.join(job.monitor, 'proj'), os.path.join(job.monitor, 'out'), '--version', '0')
	code, out, err = restoring(job, tmp_path, capsys, *argv)
	assert (code, err) == (0, ''), (code, out, err)
	assert_restored('a_destination', target)
	fake_pool.drop(disk)
	refused(job, tmp_path, capsys, branches_text(target, pool, [disk]), (pool, disk), *argv)


def test_the_printed_command_takes_out_each_branch_it_names_and_no_other(job, tmp_path, capsys, fake_pool):
	# FAILS on 427c362: mergerfs matches each name the command gives as a pattern, and they were given as listed: "disk [1]" took out the healthy "disk 1"
	# and left the disk that is out, and "e*?" took out the healthy "exy" too. FAILS on 3cc989a: setfattr stores two backslashes of its value as one, so
	# mergerfs read "c\\d" as the pattern c\d, which matches "cd": that healthy disk went and "c\d" stayed. Each name escaped for both, the command takes
	# out the three that are out, and the same restore exits 0
	v0_of(job)
	pool = ShownPool(fake_pool, job.monitor, ['disk 1', 'exy', 'cd', 'disk [1]', 'c\\d', 'e*?'])
	*healthy, bracket, backslash, star = pool.disks
	pool.hold(healthy[0], {'out/': None})
	for disk in (bracket, backslash, star):
		pool.unmount(disk)
	target = os.path.join(pool.pool, 'out', 'proj')
	argv = (os.path.join(job.monitor, 'proj'), os.path.join(job.monitor, 'out'), '--version', '0')
	code, out, err = restoring(job, tmp_path, capsys, *argv)
	assert (code, out) == (rv.EXIT_COMMAND_FAILED, ''), (code, out, err)
	pool.run_command_of(err)
	assert fake_pool.pools[pool.pool] == healthy
	named = [bracket.replace('[', '[[]'), backslash.replace('\\', '\\' * 4), star.replace('*', '[*]').replace('?', '[?]')]
	assert err == branches_text(target, pool.pool, [bracket, backslash, star], named=named)
	assert restoring(job, tmp_path, capsys, *argv)[::2] == (0, '')
	assert_restored('a_destination', target)


@pytest.mark.parametrize('case', ['its_root', 'a_folder_of_it', 'a_point_at_the_targets_place'])
def test_a_disk_not_mounted_of_a_pool_that_is_itself_a_branch_is_refused(case, job, tmp_path, capsys, fake_pool):
	# FAILS on 427c362: exit 0, the inner pool's disks never asked. The pool lists another pool's root, or a folder of that pool, and a disk; a disk of the
	# inner pool is not mounted: refused, naming the inner pool and its disk; the command takes it out of the inner pool's list, and the same restore exits 0.
	# [a_point_at_the_targets_place] every disk is mounted, but not the one fstab names at the target's place on the inner pool's disk: that place is what is
	# asked, not the branch; mounted, the same restore exits 0
	v0_of(job)
	inner = ShownPool(fake_pool, str(tmp_path / 'inner'), ['ia', 'ib'])
	ia, ib = inner.disks
	inner.hold(ia, {'media/': None})
	disk = fake_pool.add_mount(str(tmp_path / 'mnt' / 'oc'))
	pool = ShownPool(fake_pool, job.monitor, [inner.pool if case == 'its_root' else os.path.join(inner.pool, 'media'), disk], fstype=None)
	pool.hold(disk, {'out/': None})
	target = os.path.join(pool.pool, 'out', 'proj')
	argv = (os.path.join(job.monitor, 'proj'), os.path.join(job.monitor, 'out'), '--version', '0')
	if case == 'a_point_at_the_targets_place':
		point = os.path.join(ib, 'media', 'out')
		os.makedirs(point)
		write_fstab(point)
		text = hidden_text(target, point)
	else:
		inner.unmount(ib)
		text = branches_text(target, inner.pool, [ib])
	refused(job, tmp_path, capsys, text, (pool.pool, inner.pool, ia, ib, disk), *argv)
	if case == 'a_point_at_the_targets_place':
		fake_pool.add_mount(point)
	else:
		inner.run_command_of(text)
		assert fake_pool.pools[inner.pool] == [ia]
	assert restoring(job, tmp_path, capsys, *argv)[::2] == (0, '')
	assert_restored('a_destination', target)


def test_a_pool_that_lists_its_own_mount_point_is_not_asked_again(job, tmp_path, fake_pool):
	# pin: goes on, as on 427c362. A glob that takes in the pool's own mount point lists it: asking it in its turn would ask the same pool for ever
	disk = fake_pool.add_mount(str(tmp_path / 'mnt' / 'd1'))
	fake_pool.add(job.monitor, [disk, job.monitor], fstype=None)
	assert rv.refuse_hidden_restore(os.path.join(os.path.realpath(job.monitor), 'out')) is None
	assert fake_pool.reads == 1


@pytest.mark.skipif(os.geteuid() == 0, reason='root searches any folder')
def test_a_bare_branch_that_cannot_be_looked_at_counts_as_there(job, tmp_path, capsys, fake_pool):
	# FAILS on 427c362: exit 0, as os.path.lexists() answers False for EACCES too, and the branch was passed over as one whose folder is not there. b's bare
	# mount point is below a folder the user cannot search, where mergerfs, run as root, can write: refused; taken out by the command, the same restore exits 0
	v0_of(job)
	shut = tmp_path / 'shut'
	pool = ShownPool(fake_pool, job.monitor, ['a', str(shut / 'b')])
	a, b = pool.disks
	pool.hold(a, {'out/': None})
	pool.unmount(b)
	target = os.path.join(pool.pool, 'out', 'proj')
	argv = (os.path.join(job.monitor, 'proj'), os.path.join(job.monitor, 'out'), '--version', '0')
	text = branches_text(target, pool.pool, [b])
	os.chmod(shut, 0)
	try:
		# b cannot be stamped either
		refused(job, tmp_path, capsys, text, (pool.pool, a), *argv)
		pool.run_command_of(text)
		assert restoring(job, tmp_path, capsys, *argv)[::2] == (0, '')
	finally:
		os.chmod(shut, 0o700)
	assert_restored('a_destination', target)


def test_a_bare_branch_is_refused_whatever_the_create_policy(job, tmp_path, capsys, fake_pool, monkeypatch):
	# FAILS: 0.56.2 exits 0. A create policy that keeps paths (epmfs), and b's bare mount point without the folder the target goes in: nothing new is made
	# there, but a write that fills its disk is moved to any branch (mergerfs's moveonenospc, on by default), so refused as under any policy, none asked;
	# b mounted again, the same restore exits 0
	v0_of(job)
	pool = ShownPool(fake_pool, job.monitor, ['a', 'b'])
	a, b = pool.disks
	fake_pool.set_option(job.monitor, 'category.create', 'epmfs')
	pool.hold(a, {'proj/sub/b.txt': 'b-now'})
	argv, target = (os.path.join(job.monitor, 'proj', 'sub', 'b.txt'), *IN_PLACE), os.path.join(pool.pool, 'proj', 'sub', 'b.txt')
	patch = (monkeypatch, job.monitor, [a, b])
	pool.unmount(b)
	refused(job, tmp_path, capsys, branches_text(target, pool.pool, [b]), (pool.pool, a, b), *argv, patch=patch)
	pool.mount(b)
	code, out, err = restoring(job, tmp_path, capsys, *argv, patch=patch)
	assert (code, err) == (0, ''), (code, out, err)
	assert_restored('a_file_whose_folder_was_on_that_disk', target)
	assert fake_pool.option_reads == []


def test_a_glob_pool_mounted_again_is_refused_again_by_the_same_command(job, tmp_path, capsys, fake_pool, monkeypatch):
	# FAILS: 0.56.2 exits 0. A pool over a glob (/mnt/disk*), disk b dead: refused, taken out by the command, restored; the pool mounted again lists b's bare
	# folder again, so the next restore is refused with the same text, and the same command ends it again
	pool, a, b = two_disks(job, fake_pool)
	pool.unmount(b)
	patch = (monkeypatch, job.monitor, [a, b])
	argv, target = (os.path.join(job.monitor, 'proj', 'a.txt'), *IN_PLACE), os.path.join(pool.pool, 'proj', 'a.txt')
	text = branches_text(target, pool.pool, [b])
	for _ in range(2):
		refused(job, tmp_path, capsys, text, (pool.pool, a, b), *argv, patch=patch)
		pool.run_command_of(text)
		code, out, err = restoring(job, tmp_path, capsys, *argv, patch=patch)
		assert (code, err) == (0, ''), (code, out, err)
		assert_restored('a_file', target)
		fake_pool.mount(pool.pool)
		fake_pool.come_back(job.monitor, b)


@pytest.mark.parametrize('form', ['a_destination', 'a_file'])
@pytest.mark.parametrize('state', ['folder_branches', 'folder_branches_one_disk_out', 'marked', 'mixed', 'one_disk_two_folders', 'a_bind_of_a_root_folder',
	'a_read_only_disk', 'a_failed_disk', 'a_disk_out_of_the_list'])
def test_a_restore_goes_on_where_nothing_can_land_under_a_mount_point(state, form, job, tmp_path, capsys, fake_pool, monkeypatch):
	# pin: exits 0, as on 0.56.2, fstab naming every disk. A pool over folders of mounted disks, marked or not (an unmarked one waits as a job's: it
	# may be a mount point a disk left, but nothing tells); one of those disks out, its folder gone with it, so nothing can land there; a disk and a
	# folder of another; two folders of one disk; a bind mount of a root-filesystem folder, made on purpose; a disk read-only, or failed and still
	# mounted; a disk taken out of the list and unmounted. No line but for the disk out whose folder went with it, which says what that disk can bring back
	v0_of(job)
	d1 = fake_pool.add_mount(str(tmp_path / 'mnt' / 'd1'), 'f2fs')
	d2 = fake_pool.add_mount(str(tmp_path / 'mnt' / 'd2'), 'f2fs', fake_pool.ROOT_DEVICE if state == 'a_bind_of_a_root_folder' else None)
	listed = {'mixed': [d1, f'{d2}/media'], 'one_disk_two_folders': [f'{d1}/x', f'{d1}/y']}.get(state,
		[f'{d1}/media', f'{d2}/media'] if state.startswith('folder_branches') or state == 'marked' else [d1, d2])
	pool = ShownPool(fake_pool, job.monitor, listed, fstype=None)
	a, b = pool.disks
	write_fstab(d1, d2)
	if state == 'marked':
		fake_pool.mark(a, 'file')
		fake_pool.mark(b, 'attribute_empty')
	pool.hold(a, {'proj/a.txt': 'a-now', 'out/': None}, link=LINK_NOW)
	pool.hold(b, {'proj/sub/b.txt': 'b-now', 'out/': None})
	argv, target = form_on(job, pool, (a, b), form)
	if state == 'folder_branches_one_disk_out':
		pool.unmount(d2)
		assert not os.path.lexists(b) and fake_pool.pools[pool.pool] == [a, b]
	elif state == 'a_read_only_disk':
		fake_pool.set_read_only(b)
	elif state == 'a_failed_disk':
		fake_pool.fail_disk(b)
	elif state == 'a_disk_out_of_the_list':
		fake_pool.leave(job.monitor, b)
		pool.unmount(b)
	# the reads of the pool's list made by the restore's question alone: the restore's own claim lists the pool too
	looked, look = [], rv.refuse_hidden_restore

	def counted(*args, **kwargs):
		before = fake_pool.reads
		look(*args, **kwargs)
		looked.append(fake_pool.reads - before)
	monkeypatch.setattr(rv, 'refuse_hidden_restore', counted)
	code, out, err = restoring(job, tmp_path, capsys, *argv, patch=(monkeypatch, job.monitor, [a, b]))
	assert (code, err) == (0, gone_line(b, pool.pool, target) if state == 'folder_branches_one_disk_out' else ''), (code, out, err)
	assert_restored(form, target)
	# asked before the pick, after it and under the lock, each time of the pool's list
	assert looked == [1, 1, 1]


@pytest.mark.parametrize('where', ['on_a_pool', 'off_a_pool'])
def test_an_unreadable_fstab_is_said_once_and_the_restore_goes_on(where, job, tmp_path, capsys, fake_pool):
	# FAILS: 0.56.2 exits 0 with no line. fstab cannot be read, so whether a disk it names is missing cannot be told: one line on stderr, once a restore though
	# three looks read it, and the restore goes on. [on_a_pool] What needs no fstab is asked all the same: with disk b not mounted, refused for b. (A
	# folder in place on a pool is refused by the move's own look, after the line: the test of the job vault's wait, above)
	os.makedirs(rv.FSTAB_PATH)
	if where == 'off_a_pool':
		v0_of(job)
		dest = str(tmp_path / 'elsewhere')
		os.mkdir(dest)
	else:
		pool, a, b = two_disks(job, fake_pool)
		dest = os.path.join(pool.pool, 'out')
	argv = (os.path.join(job.monitor, 'proj'), dest, '--version', '0')
	if where == 'on_a_pool':
		pool.unmount(b)
		refused(job, tmp_path, capsys, branches_text(os.path.join(dest, 'proj'), pool.pool, [b]), (pool.pool, a, b), *argv)
		pool.mount(b)
	code, out, err = restoring(job, tmp_path, capsys, *argv)
	assert (code, err) == (0, unreadable_fstab_line()), (code, out, err)
	assert tree(os.path.join(dest, 'proj')) == PROJ_V0


@pytest.mark.parametrize('how', ['again', 'accept'])
def test_an_unfinished_restore_whose_marker_is_on_the_disk_out_is_refused_by_the_disk(how, job, tmp_path, capsys, fake_pool):
	# FAILS: 0.56.2 exits 2: [again] "already exists", as the pool shows the folder without its marker, [accept] nothing to accept. The unfinished
	# restore's folder is on both disks, its marker on b, which is not mounted: refused for b, nothing changed; b mounted again, the same run
	# picks it up, or keeps it
	pool, a, b = two_disks(job, fake_pool)
	unfinished_at(job, os.path.join(b, 'out', 'proj'))
	os.mkdir(os.path.join(a, 'out', 'proj'))
	pool.unmount(b)
	target = os.path.join(pool.pool, 'out', 'proj')
	assert os.path.isdir(target) and not os.path.lexists(os.path.join(target, rv.RESTORE_MARKER_NAME))
	argv = (os.path.join(job.monitor, 'proj'), os.path.join(job.monitor, 'out'), '--version', '0', *(['--accept'] if how == 'accept' else []))
	refused(job, tmp_path, capsys, branches_text(target, pool.pool, [b]), (pool.pool, a, b), *argv)
	pool.mount(b)
	os.chmod(target, 0o700)
	code, out, err = restoring(job, tmp_path, capsys, *argv)
	assert (code, err) == (0, ''), (code, out, err)
	assert_restored('accept' if how == 'accept' else 'picked_up', target)


@pytest.mark.parametrize('mode', ['RO', 'NC'])
def test_a_listed_disk_of_mode_ro_or_nc_not_mounted_is_refused(mode, job, tmp_path, capsys, fake_pool):
	# FAILS: 0.56.2 exits 0. No new file lands on a disk listed RO or NC, so the refusal is wider than the harm, which the spec accepts; its way out holds: taken
	# out by the command printed, the same restore exits 0
	pool, a, b = two_disks(job, fake_pool)
	fake_pool.set_mode(job.monitor, b, mode)
	pool.unmount(b)
	target = os.path.join(pool.pool, 'out', 'proj')
	argv = (os.path.join(job.monitor, 'proj'), os.path.join(job.monitor, 'out'), '--version', '0')
	text = branches_text(target, pool.pool, [b])
	refused(job, tmp_path, capsys, text, (pool.pool, a, b), *argv)
	pool.run_command_of(text)
	assert restoring(job, tmp_path, capsys, *argv)[::2] == (0, '')
	assert_restored('a_destination', target)


@pytest.mark.parametrize('when', ['at_the_pick', 'at_the_whole_jobs_prompt', 'at_the_wait_for_the_lock'])
def test_a_disk_that_goes_after_the_first_look_is_refused_before_anything_is_written(when, job, tmp_path, capsys, fake_pool, monkeypatch):
	# FAILS: 0.56.2 exits 0. Disk b mounted at the first look, and gone while the operator picks a version, answers the whole job's prompt, or waits for a backup
	# to end: the look after the pick, or the one under the lock, refuses, nothing written; b mounted again, the same restore exits 0
	pool, a, b = two_disks(job, fake_pool)
	form = 'the_whole_job' if when == 'at_the_whole_jobs_prompt' else 'a_destination'
	argv, target = form_on(job, pool, (a, b), form)
	name = {'at_the_pick': 'choose_version', 'at_the_whole_jobs_prompt': 'confirm_whole_job_in_place', 'at_the_wait_for_the_lock': 'command_restore_locks'}[when]
	asked, real = [], getattr(rv, name)

	def meanwhile(*args, **kwargs):
		found = real(*args, **kwargs)
		pool.unmount(b)
		asked.append(stamps(pool.pool, a, b))
		return found
	with monkeypatch.context() as patched:
		patched.setattr(rv, name, meanwhile)
		code, out, err = restoring(job, tmp_path, capsys, *argv)
	assert (code, out) == (rv.EXIT_COMMAND_FAILED, '')
	assert err.endswith(branches_text(target, pool.pool, [b])) and err.count('Not restoring') == 1, err
	assert asked == [stamps(pool.pool, a, b)]
	pool.mount(b)
	code, out, err = restoring(job, tmp_path, capsys, *argv)
	assert code == 0, (code, out, err)
	assert_restored(form, target)


def test_a_restore_below_an_automount_point_goes_on(job, tmp_path, capsys, fake_pool):
	# pin: goes on, as on 0.56.2. An fstab point systemd mounts on first use (x-systemd.automount): the table shows autofs there, which counts as mounted, the disk
	# coming at the first access below it
	v0_of(job)
	point = fake_pool.add_mount(str(tmp_path / 'mnt' / 'usb'), fstype='autofs')
	write_fstab(point)
	code, out, err = restoring(job, tmp_path, capsys, os.path.join(job.monitor, 'proj'), point, '--version', '0')
	assert (code, err) == (0, ''), (code, out, err)
	assert tree(os.path.join(point, 'proj')) == PROJ_V0


@pytest.mark.parametrize('through', ['the_destination', 'the_monitored_folder'])
def test_a_target_reached_through_a_symlink_is_asked_where_it_leads(through, job, tmp_path, capsys, fake_pool, monkeypatch):
	# FAILS: 0.56.2 exits 0. The destination, or the job's monitored folder, named by a symlink off the pool that leads onto it, disk b not mounted: refused,
	# the target named where it leads; taken out, the same restore exits 0
	link = str(tmp_path / 'link')
	if through == 'the_destination':
		pool, a, b = two_disks(job, fake_pool)
		os.symlink(os.path.join(job.monitor, 'out'), link)
		argv, target, form = (os.path.join(job.monitor, 'proj'), link, '--version', '0'), os.path.join(pool.pool, 'out', 'proj'), 'a_destination'
	else:
		os.symlink(job.monitor, link)
		pool, a, b = two_disks(job._replace(monitor=link), fake_pool)
		argv, target, form = (os.path.join(link, 'proj', 'a.txt'), *IN_PLACE), os.path.join(pool.pool, 'proj', 'a.txt'), 'a_file'
	assert not target.startswith(link)
	patch = (monkeypatch, job.monitor, [a, b])
	pool.unmount(b)
	text = branches_text(target, pool.pool, [b])
	refused(job, tmp_path, capsys, text, (pool.pool, a, b), *argv, patch=patch)
	pool.run_command_of(text)
	code, out, err = restoring(job, tmp_path, capsys, *argv, patch=patch)
	assert (code, err) == (0, ''), (code, out, err)
	assert_restored(form, target)


def test_the_printed_command_names_a_branch_as_the_pool_lists_it(job, tmp_path, capsys, fake_pool):
	# FAILS: 0.56.2 exits 0. A branch listed by a symlink: mergerfs takes a branch out by the name it lists it under, so the text and its command name the
	# symlink, not the folder it leads to (run_command_of() finds the name in the list); then the same restore exits 0
	v0_of(job)
	os.makedirs(tmp_path / 'disks' / 'b')
	listed = str(tmp_path / 'by-label')
	os.symlink(tmp_path / 'disks' / 'b', listed)
	pool = ShownPool(fake_pool, job.monitor, ['a', listed])
	a, b = pool.disks
	assert os.path.realpath(listed) == b != listed
	pool.hold(a, {'out/': None})
	pool.unmount(b)
	target = os.path.join(pool.pool, 'out', 'proj')
	argv = (os.path.join(job.monitor, 'proj'), os.path.join(job.monitor, 'out'), '--version', '0')
	text = branches_text(target, pool.pool, [listed])
	refused(job, tmp_path, capsys, text, (pool.pool, a, b), *argv)
	pool.run_command_of(text)
	assert restoring(job, tmp_path, capsys, *argv)[::2] == (0, '')
	assert_restored('a_destination', target)


@pytest.mark.parametrize('fstab', ['names_it', 'does_not_name_it'])
def test_a_bare_mount_point_on_another_mounted_disk_is_told_by_fstab_alone(fstab, job, tmp_path, capsys, fake_pool):
	# FAILS: [names_it] 0.56.2 exits 0. The disks' mount points are folders of another mounted disk, not of the root filesystem; disk b not mounted: refused where
	# fstab names it, and b mounted again, the same restore exits 0.
	# [does_not_name_it] pin: goes on, as on 0.56.2, with no line: nothing tells that folder from one of a mounted disk listed on purpose (README line 77)
	fake_pool.add_mount(str(tmp_path / 'disks'))
	pool, a, b = two_disks(job, fake_pool)
	if fstab == 'names_it':
		write_fstab(a, b)
	pool.unmount(b)
	target = os.path.join(pool.pool, 'out', 'proj')
	argv = (os.path.join(job.monitor, 'proj'), os.path.join(job.monitor, 'out'), '--version', '0')
	if fstab == 'names_it':
		refused(job, tmp_path, capsys, branches_text(target, pool.pool, [b]), (pool.pool, a, b), *argv)
		pool.mount(b)
	assert restoring(job, tmp_path, capsys, *argv)[::2] == (0, '')
	assert_restored('a_destination', target)


def test_a_restore_goes_on_where_the_mount_table_cannot_be_read(job, tmp_path, capsys, fake_pool, monkeypatch):
	# pin: goes on, as on 0.56.2, for a file the pool would refuse while the table reads (disk b not mounted): which mounts there are cannot be told, and the
	# command's own warning of the vault says so, exit 1
	pool, a, b = two_disks(job, fake_pool)
	pool.unmount(b)
	target = os.path.join(pool.pool, 'proj', 'a.txt')
	def unreadable():
		raise OSError(errno.EIO, os.strerror(errno.EIO))
	with monkeypatch.context() as patched:
		patched.setattr(rv, 'read_mount_table', unreadable)
		code, out, err = restoring(job, tmp_path, capsys, os.path.join(job.monitor, 'proj', 'a.txt'), *IN_PLACE, patch=(monkeypatch, job.monitor, [a, b]))
	assert code == rv.EXIT_COMMAND_FAILED and err.startswith('Warning: the mount table cannot be read: ') and 'Not restoring' not in err, (code, out, err)
	assert_restored('a_file', target)


# ---- round 0.56.3, spec D4: a folder alone is asked of its pool before it is moved aside (refuse_pool_split()), before a version is picked and under the
# restore lock. A move of one disk's copy of a link, a FIFO or a node is never silent: the copy left shows, and the restore does not write over it

# a link's text, and a FIFO's mode: V0's, and what is there now
ENTRIES = {'link': (V0_LINK, LINK_NOW), 'fifo': (0o600, 0o640)}


def put_entry(path, what):
	'''At path a link of the text what, or a FIFO of the mode what.'''
	if isinstance(what, str):
		os.symlink(what, path)
	else:
		os.mkfifo(path)
		os.chmod(path, what)


def entry_at(path):
	'''The text of the link at path, or the mode of the FIFO there, as put_entry() takes it.'''
	st = os.lstat(path)
	assert stat.S_ISLNK(st.st_mode) or stat.S_ISFIFO(st.st_mode), path
	return os.readlink(path) if stat.S_ISLNK(st.st_mode) else stat.S_IMODE(st.st_mode)


def entry_renames(monkeypatch, fake_pool, pool, disks, one_disk):
	'''
	os.rename from now on, for an entry other than a folder that disks hold copies of: through the pool at pool it moves the first writable disk's copy
	(one_disk: a rename policy that picks one), or every writable disk's (epall), passes over a read-only disk, answers done, and shows the copy of a disk
	that still holds one; where no writable disk holds one, EROFS (docs/deps.md; what a real pool does is the test VM's). recording_renames() splits
	folders alone, and moves a read-only disk's copy too. Returns the renames of such an entry through the pool, each (source, dest).
	'''
	real, through = os.rename, []
	def rename(source, dest, *args, **kwargs):
		at, to = os.fsdecode(source), os.fsdecode(dest)
		held = [disk for disk in disks if at.startswith(pool + '/') and os.path.lexists(os.path.join(disk, os.path.relpath(at, pool)))]
		if not held:
			return real(source, dest, *args, **kwargs)
		through.append((at, to))
		moving = [disk for disk in held if not fake_pool.is_read_only(disk)][:1 if one_disk else None]
		if not moving:
			raise OSError(errno.EROFS, os.strerror(errno.EROFS), at, None, to)
		for disk in moving:
			real(os.path.join(disk, os.path.relpath(at, pool)), os.path.join(disk, os.path.relpath(to, pool)))
		real(at, to)
		left = [disk for disk in held if disk not in moving]
		if left:
			put_entry(at, entry_at(os.path.join(left[0], os.path.relpath(at, pool))))
	monkeypatch.setattr(os, 'rename', rename)
	return through


@pytest.mark.parametrize('kind', ENTRIES)
@pytest.mark.parametrize('beside', ['a_one_disk_rename', 'a_read_only_disk'])
def test_in_place_of_anything_but_a_folder_or_a_file_on_two_disks_loses_nothing(kind, beside, job, tmp_path, capsys, fake_pool, monkeypatch):
	# FAILS: refused by the folder it is in, for the action policies, or for the read-only disk. A link, or a FIFO, on both disks of the pool, as a create
	# policy of all or epall puts it: the first run moves one disk's copy aside, finds the other's at the name, and says so, exit 1; the same restore again
	# moves that one aside too and exits 0, every disk's old copy under a name aside. [a_read_only_disk] The runs after the first end at the read-only
	# disk's own error, exit 1, until it is writable, and then exit 0. A node needs root: tests/test_pool_writer.py, in the test VM
	v0, now = ENTRIES[kind]
	seed_monitor(job, {'proj/a.txt': 'a-v0'})
	place = os.path.join(job.monitor, 'proj', 'entry')
	put_entry(place, v0)
	run_backup(job)
	write_rule(job)
	os.unlink(place)
	put_entry(place, now)
	a, b = fake_pool.add(job.monitor, ['a', 'b'])
	for disk in (a, b):
		os.mkdir(os.path.join(disk, 'proj'))
		put_entry(os.path.join(disk, 'proj', 'entry'), now)
	pool = os.path.realpath(job.monitor)
	target = os.path.join(pool, 'proj', 'entry')
	if beside == 'a_one_disk_rename':
		fake_pool.set_option(job.monitor, 'category.action', 'epall,epmfs')
	else:
		fake_pool.set_read_only(b)
	through = entry_renames(monkeypatch, fake_pool, pool, [a, b], one_disk=beside == 'a_one_disk_rename')
	def held():
		return [{name: entry_at(os.path.join(disk, 'proj', name)) for name in os.listdir(os.path.join(disk, 'proj'))} for disk in (a, b)]
	code, out, err = command(tmp_path, capsys, 'restore', place, *IN_PLACE)
	assert code == rv.EXIT_COMMAND_FAILED and f'{target} appeared while restoring; left untouched' in err, (code, out, err)
	[first] = moved_aside(target)
	assert out.splitlines()[0] == f'Moved {target} aside to {first}'
	split = [{os.path.basename(first): now}, {'entry': now}]
	assert held() == split and entry_at(target) == now
	if beside == 'a_read_only_disk':
		for _ in range(2):
			code, out, err = command(tmp_path, capsys, 'restore', place, *IN_PLACE)
			assert (code, out) == (rv.EXIT_COMMAND_FAILED, '') and err.startswith(f'Cannot move {target} aside: [Errno {errno.EROFS}] '), (code, out, err)
			assert held() == split and moved_aside(target) == [first]
		fake_pool.set_read_only(b, False)
	code, out, err = command(tmp_path, capsys, 'restore', place, *IN_PLACE)
	assert (code, err) == (0, ''), (code, out, err)
	[second] = [aside for aside in moved_aside(target) if aside != first]
	assert held() == [{os.path.basename(first): now}, {os.path.basename(second): now}] and entry_at(target) == v0
	assert len(through) == (2 if beside == 'a_one_disk_rename' else 4) and fake_pool.option_reads == []


def folders_of_disks(job, tmp_path, fake_pool, folders, marked=True, link=None):
	'''
	V0 (v0_of()), then the monitored folder a pool over a folder of each of len(folders) disks mounted at mnt/d1, mnt/d2, ..., named as folders give
	(None: the disk's mount point itself), the last listed by a symlink named link when one is given, each folder marked with mergerfs's branch marker: the
	first holds proj/a.txt and proj/link, the second proj/sub, the third proj/c.txt. (The ShownPool, the disks' mount points, the branches' real paths.)
	'''
	v0_of(job)
	disks = [fake_pool.add_mount(str(tmp_path / 'mnt' / f'd{number}')) for number in range(1, len(folders) + 1)]
	listed = [os.path.join(disk, name) if name else disk for disk, name in zip(disks, folders)]
	if link is not None:
		os.mkdir(listed[-1])
		os.symlink(listed[-1], tmp_path / link)
		listed[-1] = str(tmp_path / link)
	pool = ShownPool(fake_pool, job.monitor, listed, fstype=None)
	for branch, name in zip(pool.disks, folders):
		if marked and name:
			fake_pool.mark(branch, 'attribute_empty')
	for branch, held, text in zip(pool.disks, ({'proj/a.txt': 'a-now'}, {'proj/sub/b.txt': 'b-now'}, {'proj/c.txt': 'c-now'}), (LINK_NOW, None, None)):
		pool.hold(branch, held, link=text)
	return pool, disks, pool.disks


# what folders_of_disks() put on each disk, below proj
HELD_NOW = ({'a.txt': 'a-now', 'link': ('->', LINK_NOW)}, {'sub/': None, 'sub/b.txt': 'b-now'}, {'c.txt': 'c-now'})


def not_mounted_refusal(target, pool, branches, named=None):
	'''
	The line a restore in place of the folder target is refused with where the job vault's wait counts branches of the pool as not mounted: that reason in
	refusal()'s frame, then the way out of branches_text().
	'''
	many = len(branches) > 1
	line = refusal(target, pool, f'disk{"s" if many else ""} {", ".join(branches)} of pool {pool} {"are" if many else "is"} not mounted')
	return f'{line[:-1]}; {branches_text(target, pool, branches, named=named).split("; ")[1]}\n'


@pytest.mark.parametrize('way', ['mounted_again', 'taken_out'])
@pytest.mark.parametrize('out', ['one_disk', 'two_disks', 'an_unmarked_folder_of_a_mounted_disk'])
def test_a_folder_in_place_on_a_pool_of_folders_with_a_disk_out_names_the_way_out_that_ends_it(out, way, job, tmp_path, capsys, fake_pool, monkeypatch):
	# FAILS: refused as here, but with no way out for a disk that has died: "is not mounted ... once that is put right, run the restore again". A pool of
	# marked folders of disks, one disk out, or two of three, each folder gone with its disk: nothing can land there, so a restore goes on but for the move
	# of a folder, whose part on that disk stays behind. The refusal gives the command of the restore's first question; taken out by it, the same restore
	# exits 0, and what the disk holds shows again once it is back and listed; mounted again, it exits 0 with all of what was there in one folder aside.
	# [an_unmarked_folder_...] The wait counts a mounted disk's folder with no marker as not mounted, as it may be the mount point a disk left: the same line,
	# and it ends both ways too, marked in place of mounted. [two_disks] The third is listed by a symlink, so the reason names the folder it leads to, as the
	# wait does, and the command the name the pool lists
	unmarked = out == 'an_unmarked_folder_of_a_mounted_disk'
	if out == 'two_disks':
		pool, disks, branches = folders_of_disks(job, tmp_path, fake_pool, ['media'] * 3, link='c\\d [1]')
	else:
		pool, disks, branches = folders_of_disks(job, tmp_path, fake_pool, [None if unmarked else 'media', 'media'], marked=not unmarked)
	gone, listed = branches[1:], list(fake_pool.pools[pool.pool])
	assert (listed == branches) == (out != 'two_disks')
	if not unmarked:
		for disk in disks[1:]:
			pool.unmount(disk)
		assert not [branch for branch in gone if os.path.lexists(branch)]
	argv, target = (os.path.join(job.monitor, 'proj'), *IN_PLACE), os.path.join(pool.pool, 'proj')
	patch = (monkeypatch, job.monitor, branches)
	text = not_mounted_refusal(target, pool.pool, gone, named=[name.replace('\\', '\\' * 4).replace('[', '[[]') for name in listed[1:]])
	refused(job, tmp_path, capsys, text, (pool.pool, *disks), *argv, patch=patch)
	if way == 'mounted_again':
		for disk, branch in zip(disks[1:], gone):
			fake_pool.mark(branch, 'file') if unmarked else pool.mount(disk)
	else:
		pool.run_command_of(text)
		assert fake_pool.pools[pool.pool] == listed[:1]
		patch = (monkeypatch, job.monitor, branches[:1])
	code, said, err = restoring(job, tmp_path, capsys, *argv, patch=patch)
	assert (code, err) == (0, ''), (code, said, err)
	assert_restored('a_folder', target)
	[aside] = moved_aside(target)
	if way == 'mounted_again':
		assert tree(aside) == {name: held for part in HELD_NOW[:len(branches)] for name, held in part.items()}
	else:
		assert tree(aside) == HELD_NOW[0]
		if not unmarked:
			for disk in disks[1:]:
				pool.mount(disk)
		fake_pool.pools[pool.pool][:] = listed
		pool.show()
		assert [tree(os.path.join(branch, 'proj')) for branch in gone] == list(HELD_NOW[1:len(branches)])
		assert os.path.lexists(os.path.join(target, 'sub', 'b.txt'))


def test_a_disk_out_beside_another_cause_gets_its_way_out_once_the_other_is_put_right(job, tmp_path, capsys, fake_pool, monkeypatch):
	# FAILS at the second refusal, which gave no way out. Of three marked folders one is gone with its disk and another is on a read-only disk: both named, with
	# the read-only disk's way out alone, as the command would not end this refusal; that disk writable, the line of the disk out with its command; taken out,
	# the same restore exits 0
	pool, disks, branches = folders_of_disks(job, tmp_path, fake_pool, ['media'] * 3)
	pool.unmount(disks[1])
	fake_pool.set_read_only(disks[2])
	argv, target = (os.path.join(job.monitor, 'proj'), *IN_PLACE), os.path.join(pool.pool, 'proj')
	patch = (monkeypatch, job.monitor, branches)
	refused(job, tmp_path, capsys, refusal(target, pool.pool, f'disk {branches[1]} of pool {pool.pool} is not mounted; disk {branches[2]} of pool {pool.pool} is '
		f'read-only and holds part of {target}: waiting for it to be writable ({rv.read_only_way_out(disks[2], True, branches[2])})'), (pool.pool, *disks), *argv, patch=patch)
	fake_pool.set_read_only(disks[2], False)
	text = not_mounted_refusal(target, pool.pool, [branches[1]])
	refused(job, tmp_path, capsys, text, (pool.pool, *disks), *argv, patch=patch)
	pool.run_command_of(text)
	code, out, err = restoring(job, tmp_path, capsys, *argv, patch=patch)
	assert (code, err) == (0, ''), (code, out, err)
	assert_restored('a_folder', target)


def test_a_folder_in_place_on_a_pool_of_unmarked_folders_goes_on_once_they_are_marked(job, tmp_path, capsys, fake_pool, monkeypatch):
	# FAILS: as above, no way out. No branch counts as mounted, so the pool has no other disk, which the way out says it needs. The folders marked, as README line 77 says,
	# the same restore exits 0
	pool, disks, branches = folders_of_disks(job, tmp_path, fake_pool, ['media'] * 2, marked=False)
	argv, target = (os.path.join(job.monitor, 'proj'), *IN_PLACE), os.path.join(pool.pool, 'proj')
	patch = (monkeypatch, job.monitor, branches)
	refused(job, tmp_path, capsys, not_mounted_refusal(target, pool.pool, branches), (pool.pool, *disks), *argv, patch=patch)
	for branch in branches:
		fake_pool.mark(branch, 'file')
	code, out, err = restoring(job, tmp_path, capsys, *argv, patch=patch)
	assert (code, err) == (0, ''), (code, out, err)
	assert_restored('a_folder', target)


@pytest.mark.parametrize('point', ['above_the_pool', 'below_a_disk_of_it'])
def test_a_folder_in_place_goes_on_where_a_disk_mounted_by_hand_holds_it(point, job, tmp_path, capsys, fake_pool, monkeypatch):
	# FAILS: refused, "<point> is not mounted (/etc/fstab names it)". fstab names a point with nothing mounted there, above the pool and its disks, or above the
	# folder's place on one of them, and what is mounted by hand below that point (the pool and its disks, or a disk of its own) holds the folder: nothing is
	# hidden, so the move takes every disk's part and the restore exits 0, as for every other form
	v0_of(job, {**V0_TREE, 'by/hand/dir/f.txt': 'f-v0'})
	pool = ShownPool(fake_pool, job.monitor, ['a', 'b'])
	a, b = pool.disks
	fake_pool.add_mount(os.path.join(b, 'by', 'hand'))
	pool.hold(a, {'by/hand/dir/a.txt': 'a-now'})
	pool.hold(b, {'by/hand/dir/f.txt': 'f-now'})
	named = os.path.realpath(tmp_path) if point == 'above_the_pool' else os.path.join(b, 'by')
	write_fstab(named)
	target = os.path.join(pool.pool, 'by', 'hand', 'dir')
	place = target if point == 'above_the_pool' else os.path.join(b, 'by', 'hand', 'dir')
	assert rv.unmounted_fstab_point(place, rv.read_mount_table(), rv.fstab_mount_points(rv.read_mount_table())) == named
	code, out, err = restoring(job, tmp_path, capsys, os.path.join(job.monitor, 'by', 'hand', 'dir'), *IN_PLACE, patch=(monkeypatch, job.monitor, [a, b]))
	assert (code, err) == (0, ''), (code, out, err)
	[aside] = moved_aside(target)
	assert tree(aside) == {'a.txt': 'a-now', 'f.txt': 'f-now'} and tree(target) == {'f.txt': 'f-v0'}


@pytest.mark.parametrize('when', ['before', 'while'])
def test_a_folders_pool_is_asked_before_a_version_is_picked_and_again_under_the_lock(when, job, tmp_path, capsys, fake_pool, monkeypatch):
	# FAILS: [before] 0.56.2 asks the pool of a folder moved aside once a version is picked: here a version is never asked for.
	# [while] pin: a disk that turns read-only while the operator picks is refused under the restore lock, nothing moved. Writable again, the same restore exits 0
	a, b, target = in_place_on_the_pool(job, fake_pool)
	picked, choose = [], rv.choose_version
	def choosing(*args, **kwargs):
		picked.append(True)
		fake_pool.set_read_only(b)
		return choose(*args, **kwargs)
	monkeypatch.setattr(rv, 'choose_version', choosing)
	if when == 'before':
		fake_pool.set_read_only(b)
	with monkeypatch.context() as patched:
		_, through = recording_renames(patched, job.monitor, [a, b], through='one disk')
		code, out, err = in_place(job, tmp_path, capsys)
	assert (code, out, err) == (rv.EXIT_COMMAND_FAILED, '', read_only_refusal(target, os.path.realpath(job.monitor), b))
	assert picked == ([] if when == 'before' else [True]) and through == []
	untouched_parts(a, b, target)
	monkeypatch.setattr(rv, 'choose_version', choose)
	fake_pool.set_read_only(b, False)
	restored_whole(job, tmp_path, capsys, fake_pool, monkeypatch, a, b, target)


def test_a_pool_is_asked_of_nothing_but_a_folder_moved_aside(job, fake_pool):
	# FAILS: no such function on 0.56.2. A pool that would split a move is asked, of the entries on it, only for a folder that is moved: not for one that is not,
	# nor for a link (to a folder of the pool here), a FIFO, a file, or a name that shows nothing
	a, b, target = in_place_on_the_pool(job, fake_pool)
	fake_pool.set_option(job.monitor, 'category.action', 'epall,epmfs')
	os.symlink('proj', os.path.join(job.monitor, 'link'))
	os.mkfifo(os.path.join(job.monitor, 'fifo'))
	pool = os.path.realpath(job.monitor)
	rv.refuse_pool_split(target, False)
	for name in ('link', 'fifo', 'proj/a.txt', 'gone'):
		rv.refuse_pool_split(os.path.join(pool, name), True)
	assert fake_pool.reads == 0 and fake_pool.option_reads == []
	with pytest.raises(rv.CommandError) as refused_with:
		rv.refuse_pool_split(target, True)
	assert (refused_with.value.message + '\n', refused_with.value.code) == (action_policies_refusal(target, pool, 'epall,epmfs'), rv.EXIT_COMMAND_FAILED)


# ---- round 0.56.3, spec D5: a folder's restore that moves no folder aside asks its pool whether the hand-over reaches every disk that holds the folder
# (refuse_pool_split(), handed): it reads the policy of each of the four calls that give a restored folder its attributes, mode, times and owner. Under one
# that acts on one disk the pool can show the folder with the restore's own mode 0700, root as its owner and the restore's time, exit 0 and no word (run in the
# test VM, 2026-12-21, mergerfs 2.42.0, category.action=epmfs). The stand-in's view shows what is written through it whatever the policy, so what each
# disk's part gets is the VM's (tests/test_pool_writer.py)

def hand_over_text(target, pool, reason):
	'''The line a folder's restore to target, on the mergerfs pool mounted at pool, is refused with where its hand-over may not reach every disk: reason, the wait's own text.'''
	return (f"{target} is on mergerfs pool {pool}, where the restored folder could keep the restore's own mode and owner on some of the disks. The problem, as "
		f"the job vault's wait words it: {reason}. This run changed nothing; once that is put right, run the restore again, or restore into a folder off the pool\n")


def set_as_printed(fake_pool, refusal):
	'''The setfattr a refusal gives for the action policies, run on the stand-in pool as printed: the option, the value and the control file are the command's.'''
	[command] = re.findall(r'\((setfattr .*?), and ', refusal)
	program, *options, control = shlex.split(command)
	assert (program, options[0], options[2], os.path.basename(control)) == ('setfattr', '-n', '-v', rv.MERGERFS_CONTROL_FILE)
	assert options[1].startswith(fake_pool.OPTION_PREFIX)
	fake_pool.set_option(os.path.dirname(control), options[1][len(fake_pool.OPTION_PREFIX):], options[3])


# each form of a restore that hands a folder over with no folder moved aside: the form of FORMS it is
HANDED_OVER = {'a_destination': 'a_destination', 'the_whole_job': 'the_whole_job', 'over_a_file': 'a_folder', 'over_a_link': 'a_folder', 'picked_up': 'picked_up',
	'accepted': 'accept'}


@pytest.mark.parametrize('function', ['func.setxattr', 'func.chmod', 'func.utimens', 'func.chown'])
@pytest.mark.parametrize('form', HANDED_OVER)
def test_a_folder_restored_onto_a_pool_whose_policy_for_its_hand_over_acts_on_one_disk_is_refused_until_it_is_epall(form, function, job, tmp_path, capsys,
		fake_pool, monkeypatch):
	# FAILS: exit 0 in each. One of the four functions' policies is epmfs, every other epall: refused with the wait's reason for the four in question 3's frame,
	# nothing changed, an unfinished restore's marker kept; category.action set to epall by the command as printed, the same restore exits 0.
	# [over_a_file, over_a_link] A folder restored in place where a file, or a link to a folder off the pool, stands now: that entry is moved aside, which
	# question 2 does not ask of, and the link is asked by the folder it is in, on the pool, not by the one it leads to. The whole job and an unfinished
	# restore are known to be a folder before a version is picked, and are refused then; the others once one is
	pool, a, b = two_disks(job, fake_pool)
	elsewhere = str(tmp_path / 'elsewhere')
	write_tree(elsewhere, {'a.txt': 'off the pool'})
	if form in ('over_a_file', 'over_a_link'):
		for disk in (a, b):
			shutil.rmtree(os.path.join(disk, 'proj'))
		if form == 'over_a_file':
			write_tree(a, {'proj': 'f-now'})
		else:
			os.symlink(elsewhere, os.path.join(a, 'proj'))
	argv, target = form_on(job, pool, (a, b), HANDED_OVER[form])
	fake_pool.set_option(job.monitor, function, 'epmfs')
	patch = (monkeypatch, job.monitor, [a, b])
	text = hand_over_text(target, pool.pool, policies_reason(pool.pool, 'epall,epmfs'))
	picked, choose = [], rv.choose_version
	with monkeypatch.context() as patched:
		patched.setattr(rv, 'choose_version', lambda *args, **kwargs: picked.append(True) or choose(*args, **kwargs))
		refused(job, tmp_path, capsys, text, (pool.pool, a, b, elsewhere), *argv, patch=patch)
	assert picked == ([] if form in ('the_whole_job', 'picked_up', 'accepted') else [True])
	assert (pool.pool, function) in fake_pool.option_reads
	assert os.path.lexists(os.path.join(target, rv.RESTORE_MARKER_NAME)) == (form in ('picked_up', 'accepted'))
	set_as_printed(fake_pool, text)
	code, out, err = restoring(job, tmp_path, capsys, *argv, patch=patch)
	assert code == 0, (code, out, err)
	assert err == '' if form != 'the_whole_job' else err.startswith(f'Restoring the whole job into {target}, on the filesystem mounted at {pool.pool} ')
	assert_restored(HANDED_OVER[form], target)
	assert tree(elsewhere) == {'a.txt': 'off the pool'}
	if form in ('over_a_file', 'over_a_link'):
		[aside] = moved_aside(target)
		if form == 'over_a_link':
			assert os.readlink(aside) == elsewhere
		else:
			with open(aside, encoding='utf-8') as f:
				assert f.read() == 'f-now'


def test_a_pool_whose_rename_alone_acts_on_one_disk_takes_a_handed_over_folder(job, tmp_path, capsys, fake_pool):
	# pin: exit 0, as on 0.56.2. func.rename=epmfs alone, so category.action reads epall,epmfs, but the four functions of the hand-over are epall: a folder
	# restored to a destination makes no rename that can split, and every disk's part gets its mode and owner. A folder moved aside there is refused as before,
	# for the whole category
	pool, a, b = two_disks(job, fake_pool)
	fake_pool.set_option(job.monitor, 'func.rename', 'epmfs')
	assert rv.read_pool_option(pool.pool, 'category.action') == 'epall,epmfs'
	argv, target = form_on(job, pool, (a, b), 'a_destination')
	code, out, err = restoring(job, tmp_path, capsys, *argv)
	assert (code, err) == (0, ''), (code, out, err)
	assert_restored('a_destination', target)
	argv, target = form_on(job, pool, (a, b), 'a_folder')
	refused(job, tmp_path, capsys, action_policies_refusal(target, pool.pool, 'epall,epmfs'), (pool.pool, a, b), *argv)


@pytest.mark.parametrize('category', ['epall', 'epmfs', 'not_answered'])
def test_a_mergerfs_that_does_not_name_a_functions_policy_is_judged_by_its_category(category, job, tmp_path, capsys, fake_pool):
	# func.setxattr answers ENODATA, as a mergerfs that does not know the name, so what it does is not known and category.action, which lists every function's
	# policy, decides. [epall] pin: exit 0. FAILS, exit 0: [epmfs] func.rename alone acts on one disk, and the three functions named are epall: refused all the
	# same, for the category's list; set to epall by the command as printed, the same restore exits 0. [not_answered] A mergerfs that answers neither: refused with
	# the wait's text, which has no command, as only a newer mergerfs answers; the other way out, a folder off the pool, exits 0, and so does the same restore
	# once category.action answers epall
	pool, a, b = two_disks(job, fake_pool)
	fake_pool.set_option(job.monitor, 'func.setxattr', errno.ENODATA)
	argv, target = form_on(job, pool, (a, b), 'a_destination')
	if category == 'epmfs':
		fake_pool.set_option(job.monitor, 'func.rename', 'epmfs')
		text = hand_over_text(target, pool.pool, policies_reason(pool.pool, 'epall,epmfs'))
		refused(job, tmp_path, capsys, text, (pool.pool, a, b), *argv)
		set_as_printed(fake_pool, text)
	elif category == 'not_answered':
		fake_pool.set_option(job.monitor, 'category.action', errno.ENODATA)
		refused(job, tmp_path, capsys, hand_over_text(target, pool.pool, f"pool {pool.pool} does not answer category.action (a mergerfs too old for it), so whether a "
			"change takes every disk's part is not known: waiting"), (pool.pool, a, b), *argv)
		elsewhere = tmp_path / 'elsewhere'
		elsewhere.mkdir()
		assert restoring(job, tmp_path, capsys, argv[0], str(elsewhere), '--version', '0')[::2] == (0, '')
		assert_restored('a_destination', str(elsewhere / 'proj'))
		fake_pool.set_option(job.monitor, 'category.action', 'epall')
	code, out, err = restoring(job, tmp_path, capsys, *argv)
	assert (code, err) == (0, ''), (code, out, err)
	assert_restored('a_destination', target)
	with pytest.raises(OSError) as unnamed:
		os.getxattr(os.path.join(pool.pool, rv.MERGERFS_CONTROL_FILE), 'user.mergerfs.func.setxattr')
	assert unnamed.value.errno == errno.ENODATA


def test_a_hand_overs_policy_that_cannot_be_read_is_the_reason(job, tmp_path, capsys, fake_pool):
	# FAILS: exit 0. The read of func.chmod fails, EIO: nothing is known then, so it is the reason, as the wait takes it; answered again, the same restore exits 0
	pool, a, b = two_disks(job, fake_pool)
	fake_pool.set_option(job.monitor, 'func.chmod', errno.EIO)
	argv, target = form_on(job, pool, (a, b), 'a_destination')
	refused(job, tmp_path, capsys, hand_over_text(target, pool.pool, f'the action policies of pool {pool.pool} cannot be read: Input/output error'), (pool.pool, a, b), *argv)
	fake_pool.set_option(job.monitor, 'func.chmod', 'epall')
	code, out, err = restoring(job, tmp_path, capsys, *argv)
	assert (code, err) == (0, ''), (code, out, err)
	assert_restored('a_destination', target)


@pytest.mark.parametrize('case', ['v0_a_folder_v1_a_file', 'v0_a_file_v1_a_folder'])
def test_the_hand_over_is_asked_by_what_the_picked_version_holds(case, job, tmp_path, capsys, fake_pool, monkeypatch):
	# A path that is a folder in one version and a file in the other, on a pool whose func.chown is epmfs.
	# [v0_a_folder_v1_a_file] FAILS: V0 exits 0. The newest version and what is there now are a file: V1's file restored to a destination asks nothing; V0's folder
	# restored in place is refused, once V0 is picked, before the file there is moved aside; set to epall by the command as printed, the same restore exits 0.
	# [v0_a_file_v1_a_folder] pin: V0's file restored to a destination exits 0 and asks nothing, though the newest version, and what is there now, are a folder
	folder, file = {'thing/x.txt': 'x'}, {'thing': 'a file'}
	seed_monitor(job, folder if case == 'v0_a_folder_v1_a_file' else file)
	run_backup(job)
	thing = os.path.join(job.monitor, 'thing')
	if case == 'v0_a_folder_v1_a_file':
		shutil.rmtree(thing)
		seed_monitor(job, file)
		run_backup(job, OrderedDict([event_entry(job, 'thing/', 'delete'), event_entry(job, 'thing', 'create')]))
	else:
		os.unlink(thing)
		seed_monitor(job, folder)
		run_backup(job, OrderedDict([event_entry(job, 'thing', 'delete'), event_entry(job, 'thing/', 'create')]))
	write_rule(job)
	kinds = ['folder', 'file'] if case == 'v0_a_folder_v1_a_file' else ['file', 'folder']
	assert [rv.resolve_version_entry(job.job_vault, version.path, 'thing', job.monitor).kind for version in rv.list_versions(job.job_vault)] == kinds
	pool = ShownPool(fake_pool, job.monitor, ['a', 'b'])
	a, b = pool.disks
	pool.hold(a, {**(file if case == 'v0_a_folder_v1_a_file' else folder), 'out/': None})
	fake_pool.set_option(job.monitor, 'func.chown', 'epmfs')
	assert restoring(job, tmp_path, capsys, thing, os.path.join(job.monitor, 'out'), '--version', '1' if case == 'v0_a_folder_v1_a_file' else '0')[::2] == (0, '')
	with open(os.path.join(pool.pool, 'out', 'thing'), encoding='utf-8') as f:
		assert f.read() == 'a file'
	assert fake_pool.option_reads == []
	if case == 'v0_a_file_v1_a_folder':
		return
	picked, choose = [], rv.choose_version
	def choosing(*args, **kwargs):
		picked.append(choose(*args, **kwargs))
		return picked[-1]
	monkeypatch.setattr(rv, 'choose_version', choosing)
	target, patch = os.path.join(pool.pool, 'thing'), (monkeypatch, job.monitor, [a, b])
	text = hand_over_text(target, pool.pool, policies_reason(pool.pool, 'epall,epmfs'))
	refused(job, tmp_path, capsys, text, (pool.pool, a, b), thing, *IN_PLACE, patch=patch)
	assert [version.number for version in picked] == [0]
	set_as_printed(fake_pool, text)
	code, out, err = restoring(job, tmp_path, capsys, thing, *IN_PLACE, patch=patch)
	assert (code, err) == (0, ''), (code, out, err)
	[aside] = moved_aside(target)
	assert os.path.isfile(aside) and tree(target) == {'x.txt': 'x'}


def test_a_version_that_cannot_restore_the_entry_says_so_and_asks_no_pool(job, tmp_path, capsys, fake_pool):
	# pin: V0's proj is a referenced backup's link to the live folder, which no run can restore: to a destination on a pool whose policies act on one disk, the
	# restore says why it failed, exit 1, and asks the pool's policies nothing, as nothing is handed over. (In place, the live folder is asked question 2 before a
	# version is picked, whatever the version holds)
	v0_of(job)
	[v0] = rv.list_versions(job.job_vault)
	shutil.rmtree(os.path.join(v0.path, 'proj'))
	os.symlink(os.path.join(job.monitor, 'proj'), os.path.join(v0.path, 'proj'))
	pool = ShownPool(fake_pool, job.monitor, ['a', 'b'])
	a, b = pool.disks
	pool.hold(a, {'proj/a.txt': 'a-now', 'out/': None})
	fake_pool.set_option(job.monitor, 'category.action', 'epall,epmfs')
	out_folder = os.path.join(pool.pool, 'out')
	code, out, err = restoring(job, tmp_path, capsys, os.path.join(job.monitor, 'proj'), out_folder, '--version', '0')
	assert (code, err) == (rv.EXIT_COMMAND_FAILED, 'FAILED proj: not held in the vault (referenced backup)\n') and out.startswith('Restored 0 entries '), (code, out, err)
	assert fake_pool.option_reads == [] and os.listdir(out_folder) == []


# ---- round 0.56.3, spec D3: a restore onto a pool says, in one line on stderr for each, what a disk the pool does not show now can bring back at the
# restored place (warn_left_copies()): a disk the daemon's record says this mount listed and the list lacks, whose copy is there; a listed branch whose folder
# went with its disk; and a disk, or the record, whose look fails. It is said under the restore lock, before anything is moved, refuses nothing and changes no
# exit code. Which copy a real pool shows once the disk is listed again is the VM's (tests/test_pool_writer.py)

def left_line(place):
	'''The line of a disk out of the pool's list that holds something at place, the target's place on it; at the pool's own root, what <disk> holds.'''
	return (f'Warning: {place} is on a disk the pool lists no more: once it is listed again, it shows beside what is restored, or in place of it. Move it '
		'away there by hand before that\n')


def untold_line(pool, target, why):
	'''The line where the record of the disks of the pool mounted at pool, or a disk, cannot be read: why, as the restore words it.'''
	return f'Warning: whether a disk of mergerfs pool {pool} still holds a copy of {target} cannot be told: {why}\n'


def gone_line(branch, pool, target):
	'''The line of branch, by the name the pool mounted at pool lists it under, whose folder is not there.'''
	return (f'Warning: {branch}, which mergerfs pool {pool} lists, is not there: if a disk that held it comes back, what it holds of {target} shows beside what '
		'is restored, or in place of it\n')


def recorded(state, pool, mount_id, disks, boot=None):
	'''The daemon's record in the state folder state, as PoolBranches.write_changes() writes it: the mount mount_id of pool listed disks in this boot. Its path.'''
	os.makedirs(state, exist_ok=True)
	path = os.path.join(state, rv.POOL_DISKS_FILE_NAME)
	with open(path, 'w', encoding='utf-8') as f:
		json.dump({'v': 1, 'boot_id': boot or rv.boot_id(), 'pools': {pool: {'id': mount_id, 'disks': sorted(disks)}}}, f)
	return path


def taken_out(tmp_path, fake_pool, pool, disk):
	'''disk goes out of the list of pool (a ShownPool) while mounted, and the daemon's record, in the state folder the commands are given, names it. The record's path.'''
	mount_id = fake_pool.unique_id(pool.pool)
	path = recorded(str(tmp_path / 'state'), pool.pool, mount_id, pool.disks)
	fake_pool.leave(pool.pool, disk)
	pool.show()
	record = rv.PoolBranches(read_only=True)
	record.load(path, rv.boot_id())
	assert record.look(pool.pool, mount_id, [each for each in pool.disks if each != disk]) == [disk]
	return path


def looks_fail(monkeypatch, disk):
	'''From now on an lstat of disk, or of anything on it, fails with EIO, as on a filesystem that shut down and stays mounted. The paths that met it.'''
	real, met = os.lstat, []
	def lstat(path, *args, **kwargs):
		if (os.fsdecode(path) + '/').startswith(disk + '/'):
			met.append(os.fsdecode(path))
			raise OSError(errno.EIO, os.strerror(errno.EIO), path)
		return real(path, *args, **kwargs)
	monkeypatch.setattr(os, 'lstat', lstat)
	return met


def warning_statx_fails(monkeypatch, disk):
	'''
	While warn_left_copies() looks, a statx (there_now()'s) of disk, or of anything on it, fails with EIO too, as such a filesystem answers neither look. Not for
	the whole run: the restore's own sync asks every listed disk by statx once its copies are in place, and fails on one that does not answer.
	'''
	warn, real = rv.warn_left_copies, rv.LIBC_STATX
	def statx(dirfd, path, flags, mask, buffer):
		if path and (os.fsdecode(path) + '/').startswith(disk + '/'):
			ctypes.set_errno(errno.EIO)
			return -1
		return real(dirfd, path, flags, mask, buffer)
	def warning(*args):
		with monkeypatch.context() as patched:
			if real is not None:
				patched.setattr(rv, 'LIBC_STATX', statx)
			warn(*args)
	monkeypatch.setattr(rv, 'warn_left_copies', warning)


# the form of FORMS each case is, and what the disk out of the list holds ('link': a symlink at proj/link), beside what two_disks() put there but for
# the_whole_job, whose disks form_on() empties first
LEFT = {
	'a_folder_moved_aside': ('a_folder', {}),
	'a_folder_wholly_on_that_disk': ('a_folder', {}),
	'a_file': ('a_file', {'proj/a.txt': 'a-old'}),
	'a_new_entry_of_a_name_it_holds': ('a_destination', {'out/proj/old.txt': 'old'}),
	'a_link': ('a_link', 'link'),
	'the_whole_job': ('the_whole_job', {'keep.txt': 'k-old'}),
	'accepted': ('accept', {'out/proj/old.txt': 'old'}),
}


@pytest.mark.parametrize('case', LEFT)
def test_a_restore_says_what_a_disk_out_of_the_list_holds_at_its_place(case, job, tmp_path, capsys, fake_pool, monkeypatch):
	# FAILS, each case: exit 0 with no line. Disk b taken out of the pool's list while mounted, as the daemon's record tells, with a copy of the target: the
	# restore goes on, exit 0, and says once where that copy is, which it leaves as it was. [a_folder_moved_aside] The listed disk's part alone is moved;
	# [a_folder_wholly_on_that_disk, a_new_entry_...] the pool shows nothing at the target; [the_whole_job] the target's place on b is b itself, a mount point
	# or a branch's own folder, which is not to be moved: the line says what b holds
	form, more = LEFT[case]
	pool, a, b = two_disks(job, fake_pool)
	argv, target = form_on(job, pool, (a, b), form)
	if case == 'a_folder_wholly_on_that_disk':
		shutil.rmtree(os.path.join(a, 'proj'))
	if more == 'link':
		os.symlink('/nowhere-old', os.path.join(b, 'proj', 'link'))
	else:
		write_tree(b, more)
	taken_out(tmp_path, fake_pool, pool, b)
	place = os.path.join(b, FORMS[form][1]) if FORMS[form][1] else b
	assert os.path.lexists(place) and os.path.lexists(target) == (case not in ('a_folder_wholly_on_that_disk', 'a_new_entry_of_a_name_it_holds'))
	held = stamps(b)
	code, out, err = restoring(job, tmp_path, capsys, *argv, patch=(monkeypatch, job.monitor, [a]))
	assert code == 0, (code, out, err)
	if case == 'the_whole_job':
		assert err.startswith('Restoring the whole job into ') and err.endswith('\n' + left_line(f'what {b} holds')) and err.count('Warning') == 1, err
	else:
		assert err == left_line(place)
	assert_restored(form, target)
	assert stamps(b) == held


@pytest.mark.parametrize('case', ['a_folder', 'the_pools_root_empty', 'the_pools_root_lost_and_found_alone'])
def test_a_restore_says_nothing_of_a_disk_out_of_the_list_that_holds_nothing_there(case, job, tmp_path, capsys, fake_pool):
	# pin: exit 0 with no line, as before. Disk b out of the list, as the record tells, holds nothing at the target's place; at the pool's own root that place
	# is b itself, which is always there: empty, or with an empty lost+found alone, it holds nothing, as the whole job's own look at its folder judges
	pool, a, b = two_disks(job, fake_pool)
	form = 'a_destination' if case == 'a_folder' else 'the_whole_job'
	argv, target = form_on(job, pool, (a, b), form)
	if case == 'the_pools_root_lost_and_found_alone':
		os.mkdir(os.path.join(b, 'lost+found'))
	taken_out(tmp_path, fake_pool, pool, b)
	code, out, err = restoring(job, tmp_path, capsys, *argv)
	assert code == 0 and 'Warning' not in err and (err == '' or form == 'the_whole_job'), (code, out, err)
	assert_restored(form, target)


@pytest.mark.parametrize('case', ['the_record_garbled', 'the_disk_unreadable'])
def test_what_cannot_be_told_is_said(case, job, tmp_path, capsys, fake_pool, monkeypatch):
	# FAILS, both: exit 0 with no line. The daemon's record cannot be decoded, or the disk it names fails every look (EIO): whether it holds a copy cannot be
	# told, which one line says, with why, and the restore goes on, exit 0
	pool, a, b = two_disks(job, fake_pool)
	write_tree(b, {'out/proj/old.txt': 'old'})
	argv, target = form_on(job, pool, (a, b), 'a_destination')
	path = taken_out(tmp_path, fake_pool, pool, b)
	if case == 'the_record_garbled':
		with open(path, 'w', encoding='utf-8') as f:
			f.write('not json')
		why = f'{path} cannot be read: Expecting value: line 1 column 1 (char 0)'
	else:
		met = looks_fail(monkeypatch, b)
		why = f'{b}/out/proj: {os.strerror(errno.EIO)}'
	code, out, err = restoring(job, tmp_path, capsys, *argv)
	assert (code, err) == (0, untold_line(pool.pool, target, why)), (code, out, err)
	assert_restored('a_destination', target)
	assert case == 'the_record_garbled' or met == [f'{b}/out/proj']


@pytest.mark.parametrize('case', ['no_file', 'of_another_boot', 'of_another_mount_id', 'off_a_pool'])
def test_no_record_says_nothing(case, job, tmp_path, capsys, fake_pool):
	# pin: exit 0 with no line, as before. Disk b out of the pool's list, still mounted, with a copy of the target, and nothing that tells of it: no record file
	# (a kernel before 6.8, or no daemon in this boot), one of another boot, or one of the pool's mount before this one. [off_a_pool] A restore to a folder on no
	# pool asks no record: one that cannot be decoded is not mentioned
	pool, a, b = two_disks(job, fake_pool)
	write_tree(b, {'out/proj/old.txt': 'old'})
	argv, target = form_on(job, pool, (a, b), 'a_destination')
	path = taken_out(tmp_path, fake_pool, pool, b)
	if case == 'no_file':
		os.unlink(path)
	elif case == 'of_another_boot':
		recorded(str(tmp_path / 'state'), pool.pool, fake_pool.unique_id(pool.pool), pool.disks, boot='another boot')
	elif case == 'of_another_mount_id':
		before = fake_pool.unique_id(pool.pool)
		fake_pool.mount(pool.pool)
		assert fake_pool.unique_id(pool.pool) != before
	else:
		with open(path, 'w', encoding='utf-8') as f:
			f.write('not json')
		elsewhere = tmp_path / 'elsewhere'
		elsewhere.mkdir()
		argv, target = (argv[0], str(elsewhere), *argv[2:]), str(elsewhere / 'proj')
	code, out, err = restoring(job, tmp_path, capsys, *argv)
	assert (code, err) == (0, ''), (code, out, err)
	assert_restored('a_destination', target)


def test_the_record_is_read_from_the_state_folder_the_command_is_given(job, tmp_path, capsys, fake_pool, monkeypatch):
	# FAILS: exit 0 with no line. $REVERB_STATE_DIR names an empty folder and --state_dir the one the daemon's record is in: the restore reads that one
	pool, a, b = two_disks(job, fake_pool)
	write_tree(b, {'out/proj/old.txt': 'old'})
	argv, target = form_on(job, pool, (a, b), 'a_destination')
	taken_out(tmp_path, fake_pool, pool, b)
	empty = tmp_path / 'another state'
	empty.mkdir()
	monkeypatch.setenv('REVERB_STATE_DIR', str(empty))
	code, out, err = restoring(job, tmp_path, capsys, *argv)
	assert (code, err) == (0, left_line(f'{b}/out/proj')), (code, out, err)
	assert_restored('a_destination', target)


def test_a_root_folder_taken_out_with_a_copy_of_the_target_goes_on_with_the_line(job, tmp_path, capsys, fake_pool):
	# FAILS: exit 0 with no line, once the folder is out. A folder of the root filesystem that the pool lists on purpose holds a copy of the target: question 1
	# refuses the restore as for a bare mount point; taken out by the command as printed, the same restore exits 0 and says what the folder holds, which it
	# leaves as it was
	v0_of(job)
	disk = fake_pool.add_mount(str(tmp_path / 'mnt' / 'd1'))
	pool = ShownPool(fake_pool, job.monitor, [disk, str(tmp_path / 'srv' / 'media')], fstype=None)
	a, b = pool.disks
	pool.hold(a, {'out/': None})
	pool.hold(b, {'out/proj/old.txt': 'old'})
	recorded(str(tmp_path / 'state'), pool.pool, fake_pool.unique_id(pool.pool), [a, b])
	argv, target = form_on(job, pool, (a, b), 'a_destination')
	text = branches_text(target, pool.pool, [b])
	refused(job, tmp_path, capsys, text, (pool.pool, a, b), *argv)
	pool.run_command_of(text)
	held = stamps(b)
	code, out, err = restoring(job, tmp_path, capsys, *argv)
	assert (code, err) == (0, left_line(f'{b}/out/proj')), (code, out, err)
	assert_restored('a_destination', target)
	assert stamps(b) == held


@pytest.mark.parametrize('case', ['question_2_refuses', 'question_3_refuses', 'the_version_cannot_restore_it'])
def test_a_restore_that_is_refused_says_nothing_of_it(case, job, tmp_path, capsys, fake_pool, monkeypatch):
	# pin: the refusal's own text alone, exit 1, as before, though disk b, out of the list as the record tells, holds a copy of the target: nothing is restored for
	# that copy to show beside. Each refuses under the restore lock: [question_2_refuses] the pool's policies set to act on one disk while the version is picked,
	# [question_3_refuses] asked by what the picked version holds. [the_version_cannot_restore_it] V0's proj is a referenced backup's link to the live folder
	v0_of(job)
	if case == 'the_version_cannot_restore_it':
		[v0] = rv.list_versions(job.job_vault)
		shutil.rmtree(os.path.join(v0.path, 'proj'))
		os.symlink(os.path.join(job.monitor, 'proj'), os.path.join(v0.path, 'proj'))
	pool = ShownPool(fake_pool, job.monitor, ['a', 'b'])
	a, b = pool.disks
	pool.hold(a, {'proj/a.txt': 'a-now', 'out/': None})
	pool.hold(b, {'proj/old.txt': 'old', 'out/proj/old.txt': 'old'})
	argv, target = form_on(job, pool, (a, b), 'a_folder' if case == 'question_2_refuses' else 'a_destination')
	taken_out(tmp_path, fake_pool, pool, b)
	if case == 'question_2_refuses':
		choose = rv.choose_version
		def choosing(*args, **kwargs):
			fake_pool.set_option(job.monitor, 'category.action', 'epall,epmfs')
			return choose(*args, **kwargs)
		monkeypatch.setattr(rv, 'choose_version', choosing)
		text = action_policies_refusal(target, pool.pool, 'epall,epmfs')
	elif case == 'question_3_refuses':
		fake_pool.set_option(job.monitor, 'func.chmod', 'epmfs')
		text = hand_over_text(target, pool.pool, policies_reason(pool.pool, 'epall,epmfs'))
	else:
		text = 'FAILED proj: not held in the vault (referenced backup)\n'
	before = stamps(pool.pool, a, b)
	code, out, err = restoring(job, tmp_path, capsys, *argv)
	assert (code, err) == (rv.EXIT_COMMAND_FAILED, text), (code, out, err)
	assert stamps(pool.pool, a, b) == before


@pytest.mark.parametrize('record', ['no_record', 'a_record'])
@pytest.mark.parametrize('form', ['a_folder', 'a_file', 'a_new_entry'])
def test_a_restore_says_that_a_listed_branch_whose_folder_is_gone_can_bring_a_copy_back(form, record, job, tmp_path, capsys, fake_pool, monkeypatch):
	# FAILS, each: exit 0 with no line. A pool over a folder of each of two disks, one disk out and its folder with it: nothing can land there, so the restore goes
	# on, and says once that what that disk holds of the target shows again if it comes back, with the daemon's record or with none (no record is needed for a
	# branch the pool lists). A folder moved aside there is question 2's refusal, whose text says it already (the test of a folder in place on such a pool, above)
	pool, disks, branches = folders_of_disks(job, tmp_path, fake_pool, ['media'] * 2)
	pool.hold(branches[0], {'out/': None})
	if record == 'a_record':
		recorded(str(tmp_path / 'state'), pool.pool, fake_pool.unique_id(pool.pool), branches)
	pool.unmount(disks[1])
	assert not os.path.lexists(branches[1]) and fake_pool.pools[pool.pool] == branches
	rel, place, options = {'a_folder': ('proj', 'out/proj', None), 'a_file': ('proj/a.txt', 'proj/a.txt', IN_PLACE), 'a_new_entry': ('proj/a.txt', 'out/a.txt', None)}[form]
	argv = (os.path.join(job.monitor, rel), *(options or (os.path.join(job.monitor, 'out'), '--version', '0')))
	target = os.path.join(pool.pool, place)
	code, out, err = restoring(job, tmp_path, capsys, *argv, patch=(monkeypatch, job.monitor, branches[:1]))
	assert (code, err) == (0, gone_line(branches[1], pool.pool, target)), (code, out, err)
	assert_restored('a_destination' if form == 'a_folder' else 'a_file', target)


def test_two_listed_branches_whose_folders_are_gone_are_said_one_line_each(job, tmp_path, capsys, fake_pool):
	# FAILS: exit 0 with no line. Two of three disks out, their folders with them, the third listed by a symlink: one line for each, by the name the pool lists it under
	pool, disks, branches = folders_of_disks(job, tmp_path, fake_pool, ['media'] * 3, link='by-label')
	pool.hold(branches[0], {'out/': None})
	listed = list(fake_pool.pools[pool.pool])
	assert listed[2] == str(tmp_path / 'by-label') != branches[2]
	for disk in disks[1:]:
		pool.unmount(disk)
	argv, target = (os.path.join(job.monitor, 'proj'), os.path.join(job.monitor, 'out'), '--version', '0'), os.path.join(pool.pool, 'out', 'proj')
	code, out, err = restoring(job, tmp_path, capsys, *argv)
	assert (code, err) == (0, gone_line(listed[1], pool.pool, target) + gone_line(listed[2], pool.pool, target)), (code, out, err)
	assert_restored('a_destination', target)


@pytest.mark.parametrize('form', ['a_link', 'a_file', 'a_destination', 'the_whole_job'])
def test_a_listed_disk_whose_look_fails_is_said(form, job, tmp_path, capsys, fake_pool, monkeypatch):
	# FAILS, each form: exit 0 with no line. A disk the pool lists answers EIO to every look, as a shut-down XFS that is still mounted does: mergerfs counts a path
	# as there only where its lstat answers, so a copy there is hidden from the restore, and shows again once the disk is mounted anew. Whether it holds one
	# cannot be told, which one line says, with the place and the error; the restore goes on, exit 0. [a_link] A link restored over a link, b's own behind EIO
	pool, a, b = two_disks(job, fake_pool)
	argv, target = form_on(job, pool, (a, b), form)
	if form == 'a_link':
		os.symlink('/nowhere-old', os.path.join(b, 'proj', 'link'))
	fake_pool.fail_disk(b)
	met = looks_fail(monkeypatch, b)
	warning_statx_fails(monkeypatch, b)
	code, out, err = restoring(job, tmp_path, capsys, *argv, patch=(monkeypatch, job.monitor, [a]))
	place = os.path.join(b, FORMS[form][1]) if FORMS[form][1] else b
	line = untold_line(pool.pool, target, f'{place}: {os.strerror(errno.EIO)}')
	assert code == 0, (code, out, err)
	assert err == line or (form == 'the_whole_job' and err.startswith('Restoring the whole job into ') and err.endswith('\n' + line) and err.count('Warning') == 1), err
	assert_restored(form, target)
	assert place in met


def test_a_listed_disk_whose_root_answers_and_cannot_be_listed_is_said(job, tmp_path, capsys, fake_pool, monkeypatch):
	# FAILS: exit 0 with no line. The whole job into the pool's own root, a listed disk b's root answering its lstat, as ext4 and btrfs answer it from memory, and
	# failing its listing with EIO, its blocks to be read from a device that is gone: mergerfs's listing passes over it, so the root reads empty and the restore
	# goes on. Whether b holds a copy cannot be told, which one line says; exit 0
	pool, a, b = two_disks(job, fake_pool)
	argv, target = form_on(job, pool, (a, b), 'the_whole_job')
	real, failed = os.listdir, []
	def listdir(*args, **kwargs):
		if args and not isinstance(args[0], int) and os.fsdecode(args[0]) == b:
			failed.append(b)
			raise OSError(errno.EIO, os.strerror(errno.EIO), b)
		return real(*args, **kwargs)
	monkeypatch.setattr(os, 'listdir', listdir)
	code, out, err = restoring(job, tmp_path, capsys, *argv, patch=(monkeypatch, job.monitor, [a]))
	line = untold_line(pool.pool, target, f'{b}: {os.strerror(errno.EIO)}')
	assert code == 0, (code, out, err)
	assert err.startswith('Restoring the whole job into ') and err.endswith('\n' + line) and err.count('Warning') == 1, err
	assert_restored('the_whole_job', target)
	assert failed == [b]


@pytest.mark.parametrize('leads', ['to_another_disk', 'within_the_disk'])
def test_a_link_on_the_way_is_a_copy_only_where_it_leads_on_the_same_disk(leads, job, tmp_path, capsys, fake_pool, monkeypatch):
	# [to_another_disk] FAILS: a line naming b's proj/a.txt, which is a's, the file being restored: proj on b, out of the list, is a link to a's proj, so the person
	# who does as the line says moves the live file away. b holds nothing of its own there: no line. [within_the_disk] pin: the link leads to a folder of b's own,
	# whose old file a look at b's proj/a.txt finds, as lstat(2) follows a link on the way: the line
	pool, a, b = two_disks(job, fake_pool)
	argv, target = form_on(job, pool, (a, b), 'a_file')
	shutil.rmtree(os.path.join(b, 'proj'))
	if leads == 'to_another_disk':
		os.symlink(os.path.join(a, 'proj'), os.path.join(b, 'proj'))
	else:
		write_tree(b, {'old-proj/a.txt': 'a-old'})
		os.symlink('old-proj', os.path.join(b, 'proj'))
	taken_out(tmp_path, fake_pool, pool, b)
	place = os.path.join(b, 'proj', 'a.txt')
	assert os.path.isfile(place)
	code, out, err = restoring(job, tmp_path, capsys, *argv, patch=(monkeypatch, job.monitor, [a]))
	assert (code, err) == (0, '' if leads == 'to_another_disk' else left_line(place)), (code, out, err)
	assert_restored('a_file', target)


def test_a_disks_name_is_printed_with_its_control_characters_escaped(job, tmp_path, capsys, fake_pool):
	# pin, with the line: a disk's name is anyone's to choose and the restore runs as root, so an escape in it reaches the terminal as text
	v0_of(job)
	pool = ShownPool(fake_pool, job.monitor, ['a', 'b\x1b[31m'])
	a, b = pool.disks
	pool.hold(a, {'out/': None})
	pool.hold(b, {'out/proj/old.txt': 'old'})
	argv, target = form_on(job, pool, (a, b), 'a_destination')
	taken_out(tmp_path, fake_pool, pool, b)
	code, out, err = restoring(job, tmp_path, capsys, *argv)
	assert '\x1b' in b and (code, err) == (0, left_line(f'{b}/out/proj'.replace('\x1b', '\\x1b'))), (code, out, err)
	assert_restored('a_destination', target)


@pytest.mark.skipif(os.geteuid() == 0, reason='root searches any folder')
def test_a_listed_disk_below_a_folder_that_cannot_be_searched_is_said(job, tmp_path, capsys, fake_pool):
	# FAILS: exit 0 with the sync's own WARNING alone. The mounted disk b is below a folder the user cannot search, so neither whether it is there nor what it holds can be
	# looked at: not known to be gone, it gets the line of what cannot be told, not the one of a branch whose folder is gone
	v0_of(job)
	shut = tmp_path / 'shut'
	pool = ShownPool(fake_pool, job.monitor, ['a', str(shut / 'b')])
	a, b = pool.disks
	pool.hold(a, {'out/': None})
	argv, target = form_on(job, pool, (a, b), 'a_destination')
	os.chmod(shut, 0)
	try:
		code, out, err = restoring(job, tmp_path, capsys, *argv)
	finally:
		os.chmod(shut, 0o700)
	assert (code, err) == (0, untold_line(pool.pool, target, f'{b}/out/proj: {os.strerror(errno.EACCES)}') + f"WARNING proj: could not sync {b}: [Errno "
		f"{errno.EACCES}] {os.strerror(errno.EACCES)}: '{b}'; what was restored there is not known to be on disk\n"), (code, out, err)
	assert_restored('a_destination', target)


def test_a_sound_pool_says_nothing_and_each_disk_is_looked_at_once(job, tmp_path, capsys, fake_pool, monkeypatch):
	# pin: exit 0 with no line, as before, a record of the pool's two disks there and both listed, each holding the folder the target goes in.
	# FAILS after that: no such function. The look costs one read of the pool's list and one lstat of the target's place on each disk; off a pool, neither
	pool, a, b = two_disks(job, fake_pool)
	argv, target = form_on(job, pool, (a, b), 'a_destination')
	state = str(tmp_path / 'state')
	recorded(state, pool.pool, fake_pool.unique_id(pool.pool), [a, b])
	code, out, err = restoring(job, tmp_path, capsys, *argv)
	assert (code, err) == (0, ''), (code, out, err)
	assert_restored('a_destination', target)
	real, looked = os.lstat, []
	def lstat(path, *args, **kwargs):
		looked.append(os.fsdecode(path))
		return real(path, *args, **kwargs)
	with monkeypatch.context() as patched:
		patched.setattr(os, 'lstat', lstat)
		for place, lists, places in ((target, 1, [f'{a}/out/proj', f'{b}/out/proj']), (str(tmp_path / 'elsewhere'), 0, [])):
			before = fake_pool.reads
			looked.clear()
			rv.warn_left_copies(place, state)
			assert fake_pool.reads - before == lists
			assert [path for path in looked if path.startswith((a + '/', b + '/'))] == places
	assert capsys.readouterr().err == ''
