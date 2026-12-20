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
# said "taken meanwhile", and run again it left two folders moved aside, neither whole; the read-only disk's split was run for the daemon's
# own renames, round 0.56's VM gate). The look is pool_state()'s with vault, and category.action's, the job vault's wait's; each refusal is
# one cause with its way out, before anything is moved. Off a pool test_in_place_folder_taken_right_after_the_move_aside
# (tests/test_restore_in_place.py) pins 0.56.1's text, which is also all a state the look cannot ask leaves

def in_place_on_the_pool(job, fake_pool):
	'''
	V0 of proj/a.txt and proj/b.txt, then a.txt changed and new.txt made; after the backup the monitored folder is made a stand-in pool of
	disks a and b (tests/test_pool_guards.py does the same), proj's parts put on the disks as the first of Task 2 item 2's four scenarios had
	them: a.txt on a, b.txt and new.txt on b (pfrd put new.txt on either disk in the others; FakePool has no union: its view, the monitored
	folder itself, holds all three, as written through the pool). The disks' real paths, and the target as the restore builds it, on its
	folder's real path.
	'''
	seed_monitor(job, {'proj/a.txt': 'a-v0', 'proj/b.txt': 'b-v0'})
	run_backup(job)
	write_rule(job)
	write(job, 'proj/a.txt', 'a-now')
	write(job, 'proj/new.txt', 'new-now')
	a, b = fake_pool.add(job.monitor, ['a', 'b'])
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


def action_policies_refusal(target, pool, actions):
	return (f"{target} is on mergerfs pool {pool}, whose action policies are {actions}, and a policy other than all or epall may act on one "
		f"disk's part of a folder only, or refuse it (erofs): moving {target} aside could then take one disk's part of it, or none. Nothing "
		f"was moved; set every action policy to epall (setfattr -n user.mergerfs.category.action -v epall {pool}/.mergerfs, and "
		"category.action=epall in the pool's mount options, after any func. option of that category; epall is mergerfs's default), then run "
		"the restore again\n")


def read_only_refusal(target, pool, disk, branch=True):
	way_out = (f"mount -o remount,rw {disk}, or its mode set back to RW in user.mergerfs.branches; an NTFS disk that Windows left hibernated is "
		"mounted read-only: end the hibernation, or take the disk out of the pool's list and mount the pool again" if branch else
		f'mount -o remount,rw {disk}; an NTFS disk that Windows left hibernated is mounted read-only: end the hibernation')
	return (f"{target} is on mergerfs pool {pool}, whose disk {disk} is read-only and holds part of it: mergerfs passes over such a disk in a "
		"rename and answers done once the other disks renamed their parts, so only those would be moved aside. Nothing was moved; make the "
		f"disk writable ({way_out}), then run the restore again\n")


@pytest.mark.parametrize('actions', ['epall,epmfs', 'erofs'])
def test_in_place_onto_a_pool_whose_action_policy_acts_on_one_disk_is_refused_before_the_move(actions, job, tmp_path, capsys, fake_pool, monkeypatch):
	# FAILS: 0.56.1 moves one disk's part aside (the stand-in splits as epmfs does) and says '<target> was taken meanwhile, ...', and its 9e8215c
	# successor said so after the move, with the long line. A folder with parts on both disks restored --in-place: exit 1 with the line, no
	# rename through the pool, every part where it was. Then the policies set to epall, the restore's run again exits 0 with one folder moved aside
	# holding all
	a, b, target = in_place_on_the_pool(job, fake_pool)
	pool = os.path.realpath(job.monitor)
	fake_pool.set_option(job.monitor, 'category.action', actions)
	with monkeypatch.context() as patched:
		_, through = recording_renames(patched, job.monitor, [a, b], through='one disk')
		code, out, err = in_place(job, tmp_path, capsys)
	assert err == action_policies_refusal(target, pool, actions)
	assert (code, out) == (rv.EXIT_COMMAND_FAILED, '')
	assert through == []
	untouched_parts(a, b, target)
	fake_pool.set_option(job.monitor, 'category.action', 'epall')
	restored_whole(job, tmp_path, capsys, fake_pool, monkeypatch, a, b, target)


@pytest.mark.parametrize('how', ['mount', 'mode'])
def test_in_place_onto_a_pool_with_a_read_only_disk_is_refused_before_the_move(how, job, tmp_path, capsys, fake_pool, monkeypatch):
	# FAILS: 9e8215c moves disk a's part aside (the stand-in splits as a read-only disk does) and says the long line after it, naming no disk.
	# Disk b, which holds part of the folder, read-only by its mount (statvfs's ST_RDONLY) or by its mode RO in the pool's branch list: exit 1
	# with the line naming b, no rename through the pool, every part where it was. Then b writable again, the same restore exits 0 with one
	# folder moved aside holding all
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
	# FAILS: as the one above. The disk holding the folder's part on branch b is a disk of its own mounted at b/proj (fstab and the mount table
	# name it), read-only, where b's own mount is writable: the pool's list does not name it, so the way out is its remount alone, and the
	# hibernation (the wait's text for such a disk)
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


def blinded(how, job, fake_pool, monkeypatch, b):
	'''The look made unable to answer, in a way each of its questions can fail; the disk b read-only by its mode, which a look that could read the modes would see.'''
	pool = job.monitor
	if how == 'no category.action':
		# a mergerfs too old for it answers ENODATA; the policy is one that picks a disk, which the look would refuse
		fake_pool.set_option(pool, 'category.action', errno.ENODATA)
	elif how == 'category.action unreadable':
		fake_pool.set_option(pool, 'category.action', errno.EIO)
	elif how == 'no modes':
		# [Q75] a mergerfs that gives no user.mergerfs.branches: a disk read-only by its mode alone is not seen
		fake_pool.set_mode(pool, b, 'RO')
		fake_pool.set_mode(pool, b, None)
	elif how == 'modes unreadable':
		fake_pool.set_mode(pool, b, 'RO')
		def failing(mount_point):
			raise OSError(errno.EIO, os.strerror(errno.EIO), mount_point)
		monkeypatch.setattr(rv, 'read_only_branches', failing)
	elif how == 'branch cannot be looked at':
		fake_pool.set_mode(pool, b, 'RO')
		kind_at = rv.kind_at
		def looking(path, *args, **kwargs):
			if os.fsdecode(path).startswith(b + '/'):
				raise PermissionError(errno.EACCES, os.strerror(errno.EACCES), path)
			return kind_at(path, *args, **kwargs)
		monkeypatch.setattr(rv, 'kind_at', looking)


@pytest.mark.parametrize('how', ['no category.action', 'category.action unreadable', 'no modes', 'modes unreadable', 'branch cannot be looked at'])
def test_in_place_onto_a_pool_the_look_cannot_ask_goes_on_and_meets_the_split_as_before(how, job, tmp_path, capsys, fake_pool, monkeypatch):
	# FAILS: 9e8215c looks at the target after the move and says its long line. Where the look cannot get an answer (a mergerfs too old for
	# category.action, an option or the modes that cannot be read, a mergerfs that gives no modes, a branch the user cannot look at) it goes on,
	# as the job vault's wait does where it cannot ask: the stand-in splits as epmfs or a read-only disk does, and the restore's next step is
	# 0.56.1's, the folder's mkdir, which never writes over a name that shows: its line, exit 1, the pool's view as the split left it
	a, b, target = in_place_on_the_pool(job, fake_pool)
	blinded(how, job, fake_pool, monkeypatch, b)
	with monkeypatch.context() as patched:
		_, through = recording_renames(patched, job.monitor, [a, b], through='one disk')
		code, out, err = in_place(job, tmp_path, capsys)
	[aside] = moved_aside(target)
	assert through == [(target, aside)]
	assert (code, out) == (rv.EXIT_COMMAND_FAILED, f'Moved {target} aside to {aside}\n')
	assert err == f'{target} was taken meanwhile, right after what was there was moved aside to {aside}: nothing was restored; run the restore again to move that aside too\n'
	assert tree(os.path.join(a, os.path.basename(aside))) == {'a.txt': 'a-now'} and not os.path.lexists(os.path.join(a, 'proj'))
	assert tree(os.path.join(b, 'proj')) == {'b.txt': 'b-v0', 'new.txt': 'new-now'}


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
