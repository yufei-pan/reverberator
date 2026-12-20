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


# ---- round 0.56.2, spec section 5: restore --in-place looks at its target right after moving it aside. On a mergerfs pool whose rename
# policy picks one disk (func.rename=epmfs, say), the move aside of a folder with parts on two disks moves one disk's part and answers done
# (Task 2 item 2's run in the test VM, 2026-12-17, mergerfs 2.42.0 over two f2fs disks: 0.56.1 then said "taken meanwhile", and run again it
# left two folders moved aside, neither whole). Off a pool test_in_place_folder_taken_right_after_the_move_aside (tests/test_restore_in_place.py)
# pins 0.56.1's text

def in_place_on_the_pool(job, fake_pool):
	'''
	V0 of proj/a.txt and proj/b.txt, then a.txt changed and new.txt made; after the backup the monitored folder is made a stand-in pool of
	disks a and b (tests/test_pool_guards.py does the same), proj's parts put on the disks as the first of Task 2 item 2's four scenarios had
	them, the one whose way out the README gives: a.txt on a, b.txt and new.txt on b (pfrd put new.txt on either disk in the others; FakePool
	has no union: its view, the monitored folder itself, holds all three, as written through the pool). The disks' real paths, and the target
	as the restore builds it, on its folder's real path.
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


def test_in_place_onto_a_pool_whose_rename_picks_one_disk_fails_with_the_line(job, tmp_path, capsys, fake_pool, monkeypatch):
	# FAILS: 0.56.1 says '<target> was taken meanwhile, ...', and a second run leaves two folders moved aside, neither whole. A folder with
	# parts on both disks restored --in-place: exit 1 with the line, nothing made at the target (its leftover part as it was)
	a, b, target = in_place_on_the_pool(job, fake_pool)
	pool = os.path.realpath(job.monitor)
	_, through = recording_renames(monkeypatch, job.monitor, [a, b], through='one disk')
	code, out, err = command(tmp_path, capsys, 'restore', os.path.join(job.monitor, 'proj'), '--in-place', '--version', '0')
	[aside] = moved_aside(target)
	assert err == (f"{target} still shows after it was moved aside to {aside}: a disk of its mergerfs pool kept part of it (a disk of the pool "
		"read-only, by its mount or by its mode in the pool's branch list, or an action policy that renames on one disk, in the pool's "
		"category.action), or another program made it meanwhile; nothing was restored. Where a disk of the pool is read-only, make it writable "
		"(mount -o remount,rw on its mount point, or its mode set back to RW in user.mergerfs.branches); where the pool's rename policy picks "
		f"one disk, set its action policies to epall (setfattr -n user.mergerfs.category.action -v epall {pool}/.mergerfs, and "
		"category.action=epall in the pool's mount options, after any func. option of that category; epall is mergerfs's default); then move "
		f"what is left at {target} to {aside} (mv -T {target} {aside}); and run the restore again\n")
	# no Moved line: the move is said by the line itself
	assert (code, out) == (rv.EXIT_COMMAND_FAILED, '')
	# the stand-in's split was reached: one rename through the pool, the target's onto the aside, which moved disk a's part alone
	assert through == [(target, aside)]
	assert tree(os.path.join(a, os.path.basename(aside))) == {'a.txt': 'a-now'} and not os.path.lexists(os.path.join(a, 'proj'))
	# nothing made at the target: its leftover part as it was, on disk b and in the pool's view
	assert tree(os.path.join(b, 'proj')) == {'b.txt': 'b-v0', 'new.txt': 'new-now'} == tree(target)


def test_in_place_whose_look_after_the_move_fails_restores_nothing(job, tmp_path, capsys, fake_pool, monkeypatch):
	# FAILS: 0.56.1 makes no look whose error it takes: the one lstat of the target after the move that its path meets is the non-strict
	# os.path.realpath() of vault_disks() (open_restore_disks(), once the folder is made), which swallows the error: the restore goes on and
	# exits 0 (a probe with this stand-in on e3c4336, whose restore code is 0.56.1's, 2026-12-20). An os.lstat stand-in raising EIO for the
	# target only once move_aside() has renamed it (a flag set by a rv.move_aside stand-in after the real call: move_target_aside() looks at
	# the target before the move too; the stand-in is reached on the parent as well, so the assert on looked proves nothing but the stand-in
	# and the stderr line below, which has one source, proves the look): the line `... was moved aside to ..., but cannot be looked at now:
	# ...`, exit 1. On the stand-in pool, the move aside taking each disk's part (mergerfs under epall): the look fails before the pool
	# is asked of, and nothing is made at the target
	a, b, target = in_place_on_the_pool(job, fake_pool)
	recording_renames(monkeypatch, job.monitor, [a, b], through='disks')
	moved, looked = [], []
	with monkeypatch.context() as patched:
		move_aside, lstat = rv.move_aside, os.lstat
		def moving_aside(path):
			aside = move_aside(path)
			moved.append(aside)
			return aside
		def looking(path, *args, **kwargs):
			if moved and os.fsdecode(path) == target:
				looked.append(path)
				raise OSError(errno.EIO, os.strerror(errno.EIO), path)
			return lstat(path, *args, **kwargs)
		patched.setattr(rv, 'move_aside', moving_aside)
		patched.setattr(os, 'lstat', looking)
		code, out, err = command(tmp_path, capsys, 'restore', os.path.join(job.monitor, 'proj'), '--in-place', '--version', '0')
	assert looked, f'no look at {target} after the move aside: {code} {out!r} {err!r}'
	[aside] = moved
	assert err == f'{target} was moved aside to {aside}, but cannot be looked at now: {os.strerror(errno.EIO)}; nothing was restored\n'
	assert (code, out) == (rv.EXIT_COMMAND_FAILED, '')
	assert moved_aside(target) == [aside] and not os.path.lexists(target)
	assert tree(os.path.join(a, os.path.basename(aside))) == {'a.txt': 'a-now'}
	assert tree(os.path.join(b, os.path.basename(aside))) == {'b.txt': 'b-v0', 'new.txt': 'new-now'}
	assert not any(os.path.lexists(os.path.join(disk, 'proj')) for disk in (a, b))
