'''
Round 9, Task 6: restore and history warn on stderr, and exit 1, while a disk of the vault's pool is missing. Round 0.56 removed the 0.54
prune whose temporaries a restore of a folder passed over, and its five tests: these three run on a design R vault made by do_backup().
'''
import errno
import os
import shutil
from collections import OrderedDict
import pytest
import reverberator as rv
from tests.harness import create_job, seed_monitor, run_backup, event_entry, write_rule, recording_renames
from tests.test_restore import tree

pytestmark = pytest.mark.unit


@pytest.fixture(autouse=True)
def _fast(poll_fast):
	return poll_fast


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


# ---- round 0.56.2, spec section 5: restore --in-place asks the target's mergerfs pool before it moves a folder aside. On a pool whose rename
# policy picks one disk (func.rename=epmfs, say), or with a disk of it read-only, the move aside of a folder with parts on two disks moves
# the other disks' parts and answers done (Task 2 item 2's run in the test VM, 2026-12-17, mergerfs 2.42.0 over two f2fs disks: 0.56.1 then
# said "taken meanwhile", and run again it left two folders moved aside, neither whole; a remounted read-only disk's split was run for the
# daemon's own renames, round 0.56's VM gate, and a disk listed RO is passed over by mergerfs's docs; a disk not mounted shows none of its
# part through the pool, so the move takes the other disks' parts alone: reasoned, not run). The look is the job vault's wait's answer for the
# target's path (pool_splits_move_aside()): the pool's problem, pool_state()'s with vault (a disk not mounted, failed or read-only holding
# part, a branch list, the modes or a branch that cannot be read), and category.action's, read and judged as the wait does; the refusal prints
# the wait's reason in one frame, before anything is moved. Off a pool test_in_place_folder_taken_right_after_the_move_aside
# (tests/test_restore_in_place.py) pins 0.56.1's text, which is also all the states the look goes on in leave (a mount table that cannot be
# read, a mergerfs that gives no modes)

def in_place_on_the_pool(job, fake_pool, fstype='xfs'):
	'''
	V0 of proj/a.txt and proj/b.txt, then a.txt changed and new.txt made; after the backup the monitored folder is made a stand-in pool of
	disks a and b (of fstype xfs or f2fs; tests/test_pool_guards.py does the same), proj's parts put on the disks as the first of Task 2 item
	2's four scenarios had them: a.txt on a, b.txt and new.txt on b (pfrd put new.txt on either disk in the others; FakePool has no union:
	its view, the monitored folder itself, holds all three, as written through the pool). Returns the disks' real paths a and b, and the target
	as the restore builds it, on its folder's real path.
	'''
	seed_monitor(job, {'proj/a.txt': 'a-v0', 'proj/b.txt': 'b-v0'})
	run_backup(job)
	write_rule(job)
	write(job, 'proj/a.txt', 'a-now')
	write(job, 'proj/new.txt', 'new-now')
	a, b = fake_pool.add(job.monitor, ['a', 'b'], fstype=fstype)
	for disk, names in ((a, ['a.txt']), (b, ['b.txt', 'new.txt'])):
		os.makedirs(os.path.join(disk, 'proj'))
		for name in names:
			shutil.copy2(os.path.join(job.monitor, 'proj', name), os.path.join(disk, 'proj', name))
	return a, b, os.path.join(os.path.realpath(job.monitor), 'proj')


def moved_aside(target):
	'''The paths a restore in place moved target aside to, beside it.'''
	folder, name = os.path.split(target)
	return sorted(os.path.join(folder, entry) for entry in os.listdir(folder) if entry.startswith(name + '.before-restore-'))


def in_place(job, tmp_path, capsys, rel='proj'):
	return command(tmp_path, capsys, 'restore', os.path.join(job.monitor, rel), '--in-place', '--version', '0')


# what was there, as the pool shows it and on each disk
THERE = {'a.txt': 'a-now', 'b.txt': 'b-v0', 'new.txt': 'new-now'}


def untouched_parts(a, b, target):
	'''Nothing was moved: the folder whole in the pool's view, each disk's part under the folder's name, no aside anywhere.'''
	assert tree(target) == THERE
	assert tree(os.path.join(a, 'proj')) == {'a.txt': 'a-now'} and tree(os.path.join(b, 'proj')) == {'b.txt': 'b-v0', 'new.txt': 'new-now'}
	assert moved_aside(target) == [] and not [name for disk in (a, b) for name in os.listdir(disk) if '.before-restore-' in name]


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
	The line a restore in place of the folder target on the mergerfs pool mounted at pool is refused with, where the job vault's wait would hold
	for it: reason, the wait's own text, in one frame.
	'''
	return (f"{target} is on mergerfs pool {pool}, where moving it aside could leave part of it behind. The pool's problem, as the job vault's wait "
		f'words it: {reason}. Nothing was moved; put the pool right as that says, then run the restore again\n')


def action_policies_refusal(target, pool, actions, erofs=False):
	'''The refusal where the pool's action policies are actions (erofs: the one that is no all or epall refuses a change, where another acts on one disk).'''
	way_out = (f"setfattr -n user.mergerfs.category.action -v epall {pool}/.mergerfs, and category.action=epall in the pool's mount options, "
		"after any func. option of that category; epall is mergerfs's default")
	acts = 'a rename, a link, a removal, or a change of a mode, an owner, times or extended attributes'
	if erofs:
		return refusal(target, pool, f'the action policies of pool {pool} are {actions}, and erofs refuses {acts} where it is set: waiting for it ({way_out})')
	return refusal(target, pool, f"the action policies of pool {pool} are {actions}, of which one may act on a folder's part on one disk only ({acts}): waiting for it ({way_out})")


def read_only_refusal(target, pool, disk, branch=True):
	'''The refusal where disk, a branch of the pool's list (branch) or a disk mounted below one, is read-only and holds part of target.'''
	way_out = (f"mount -o remount,rw {disk}, or its mode set back to RW in user.mergerfs.branches; an NTFS disk that Windows left hibernated is "
		"mounted read-only: end the hibernation, or take the disk out of the pool's list and mount the pool again" if branch else
		f'mount -o remount,rw {disk}; an NTFS disk that Windows left hibernated is mounted read-only: end the hibernation')
	return refusal(target, pool, f'disk {disk} of pool {pool} is read-only and holds part of {target}: waiting for it to be writable ({way_out})')


@pytest.mark.parametrize('actions, erofs', [('epall,epmfs', False), ('erofs', True)], ids=['acts on one disk', 'erofs refuses'])
def test_in_place_onto_a_pool_whose_action_policy_is_not_all_or_epall_is_refused_before_the_move(actions, erofs, job, tmp_path, capsys, fake_pool, monkeypatch):
	# FAILS: 0.56.1 moves one disk's part aside (the stand-in splits as epmfs does) and says '<target> was taken meanwhile, ...', and its 9e8215c
	# successor said so after the move, with the long line. A folder with parts on both disks restored --in-place: exit 1 with the wait's reason
	# for the policies in the frame, no rename through the pool, every part where it was. Then the policies set to epall, the restore's run
	# again exits 0 with one folder moved aside holding all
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
	# FAILS: 9e8215c moves disk a's part aside (the stand-in splits as a read-only disk does) and says the long line after it, naming no disk.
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
	# FAILS: as the one above. The disk holding the folder's part on branch b is a disk of its own mounted at b/proj (the mount table names it;
	# no fstab is written), read-only, where b's own mount is writable: the pool's list does not name it, so the way out is its remount alone,
	# and the hibernation (the wait's text for such a disk). The test ends at the refusal: this disk is mounted at the folder's own place, so
	# once it is writable the next run is refused for the mount point (test_in_place_onto_a_pool_with_a_disk_mounted_at_the_folders_own_place...)
	a, b, target = in_place_on_the_pool(job, fake_pool)
	pool = os.path.realpath(job.monitor)
	nested = fake_pool.add_mount(os.path.join(b, 'proj'))
	fake_pool.set_read_only(nested)
	with monkeypatch.context() as patched:
		_, through = recording_renames(patched, job.monitor, [a, b], through='one disk')
		code, out, err = in_place(job, tmp_path, capsys)
	assert err == read_only_refusal(target, pool, nested, branch=False)
	assert (code, out) == (rv.EXIT_COMMAND_FAILED, '')
	assert through == []
	untouched_parts(a, b, target)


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


def break_pool(how, fake_pool, broken, pool, b):
	'''
	The pool made one the job vault's wait holds for (disk b of the pool at pool, the one holding part of the folder, or the pool's own reads;
	broken, a MonkeyPatch the test undoes before the pool is put right): the wait's reason for it, and what puts the pool right again.
	'''
	if how == 'disk not mounted':
		fake_pool.drop(b)
		return f'disk {b} of pool {pool} is not mounted', lambda: fake_pool.mount(b)
	if how in ('f2fs disk failed', 'disk cannot be read'):
		# an f2fs disk that stopped on an error stays mounted and answers statx, with its checkpoint's error flag set; an xfs one fails statx
		fake_pool.fail_disk(b)
		reason = (f'disk {b} of pool {pool} has failed: its f2fs checkpoint reports an error' if how == 'f2fs disk failed'
			else f'disk {b} of pool {pool} cannot be read: Input/output error')
		return reason, lambda: fake_pool.recover(b)
	if how == 'branch list cannot be read':
		fake_pool.unreadable(pool)
		return f'the disks of pool {pool} cannot be listed: Operation not supported', lambda: fake_pool.unreadable_pools.pop(pool)
	if how == 'modes cannot be read':
		def failing(mount_point):
			raise OSError(errno.EIO, os.strerror(errno.EIO), mount_point)
		broken.setattr(rv, 'read_only_branches', failing)
		return f'the modes of the disks of pool {pool} cannot be read: Input/output error', lambda: None
	if how == 'branch cannot be looked at':
		kind_at = rv.kind_at
		def looking(path, *args, **kwargs):
			if os.fsdecode(path).startswith(b + '/'):
				raise PermissionError(errno.EACCES, os.strerror(errno.EACCES), path)
			return kind_at(path, *args, **kwargs)
		broken.setattr(rv, 'kind_at', looking)
		return f'disk {b} of pool {pool} cannot be read: Permission denied', lambda: None
	if how == 'category.action cannot be read':
		fake_pool.set_option(pool, 'category.action', errno.EIO)
		return (f'the action policies of pool {pool} cannot be read: Input/output error',
			lambda: fake_pool.set_option(pool, 'category.action', 'epall'))
	if how == 'category.action not answered':
		# a mergerfs too old for it answers ENODATA
		fake_pool.set_option(pool, 'category.action', errno.ENODATA)
		return (f"pool {pool} does not answer category.action (a mergerfs too old for it), so whether a change takes every disk's part is not known: "
			'waiting', lambda: fake_pool.set_option(pool, 'category.action', 'epall'))
	raise ValueError(how)


@pytest.mark.parametrize('how', ['disk not mounted', 'f2fs disk failed', 'disk cannot be read', 'branch list cannot be read', 'modes cannot be read',
	'branch cannot be looked at', 'category.action cannot be read', 'category.action not answered'])
def test_in_place_onto_a_pool_the_job_vault_wait_holds_for_is_refused_before_the_move(how, job, tmp_path, capsys, fake_pool, monkeypatch):
	# FAILS: 4676cfa reads only the read-only disks and the action policies it can read, and goes on where pool_state() names a problem or the
	# policies cannot be had: the stand-in splits as a pool does with a disk it passes over (or gives nothing of), 0.56.1's "taken meanwhile"
	# line follows after a move of the other disk's part, and (for a disk not mounted or failed, reasoned, not run) the hidden part merges with
	# the restored folder when the disk is back. The wait holds in each state, so the restore refuses with the wait's reason in the frame, before
	# the move: no rename through the pool, every part where it was; then the pool put right, the same restore exits 0, one aside holding all
	a, b, target = in_place_on_the_pool(job, fake_pool, 'f2fs' if how == 'f2fs disk failed' else 'xfs')
	pool = os.path.realpath(job.monitor)
	with monkeypatch.context() as broken:
		reason, fix = break_pool(how, fake_pool, broken, pool, b)
		with monkeypatch.context() as patched:
			_, through = recording_renames(patched, job.monitor, [a, b], through='one disk')
			code, out, err = in_place(job, tmp_path, capsys)
	assert err == refusal(target, pool, reason)
	assert (code, out) == (rv.EXIT_COMMAND_FAILED, '')
	assert through == []
	untouched_parts(a, b, target)
	fix()
	restored_whole(job, tmp_path, capsys, fake_pool, monkeypatch, a, b, target)


def test_in_place_onto_a_pool_with_a_disk_mounted_at_the_folders_own_place_is_refused_before_the_move(job, tmp_path, capsys, fake_pool, monkeypatch):
	# FAILS: 4676cfa asks the pool's problem and its policies, and a writable disk mounted at b/proj, the folder's own place on branch b, is
	# neither: the move aside takes disk a's part and answers done (a mount point cannot be renamed: EBUSY on b, reasoned from rename(2) and not
	# run through mergerfs), the part on b stays under the name. Exit 1 with the line naming the mount point, no rename through the pool, every
	# part where it was. The way out is a restore into a folder, which this test does not run
	a, b, target = in_place_on_the_pool(job, fake_pool)
	pool = os.path.realpath(job.monitor)
	nested = fake_pool.add_mount(os.path.join(b, 'proj'))
	with monkeypatch.context() as patched:
		_, through = recording_renames(patched, job.monitor, [a, b], through='one disk')
		code, out, err = in_place(job, tmp_path, capsys)
	assert err == (f'{target} is on mergerfs pool {pool}, where moving it aside could leave part of it behind: {nested} is the mount point of a '
		'disk, which cannot be moved aside. Nothing was moved; restore into a folder instead (give a destination in place of --in-place)\n')
	assert (code, out) == (rv.EXIT_COMMAND_FAILED, '')
	assert through == []
	untouched_parts(a, b, target)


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


def test_a_restore_asks_no_pool_where_the_mount_table_cannot_be_read(tmp_path, monkeypatch):
	# a mount table that cannot be read names no pool, for every command (a command's pool warning says so): the look goes on
	def unreadable():
		raise OSError(errno.EIO, os.strerror(errno.EIO))
	monkeypatch.setattr(rv, 'read_mount_table', unreadable)
	assert rv.pool_splits_move_aside(str(tmp_path)) is None


def test_in_place_of_a_file_on_a_pool_that_would_split_a_folder_asks_the_pool_nothing(job, tmp_path, capsys, fake_pool, monkeypatch):
	# a pin (passes on 9e8215c): a regular file sits whole on one disk, so its rename moves it or fails with its own error; only a folder is
	# asked. Policies that act on one disk and a disk read-only, and the restore of proj/a.txt reads neither the policies nor the modes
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
