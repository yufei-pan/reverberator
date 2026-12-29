'''
Round 9, Task 6: restore and history warn on stderr, and exit 1, while a disk of the vault's pool is missing. Round 0.56 removed the 0.54
prune whose temporaries a restore of a folder passed over, and its five tests: these three run on a design R vault made by do_backup().
'''
import contextlib
import ctypes
import errno
import fcntl
import json
import os
import re
import shlex
import shutil
import signal
import stat
import sys
import time
from collections import OrderedDict
from types import SimpleNamespace
import pytest
import reverberator as rv
from tests.harness import access_list, create_job, event_entry, fstab_escape, recording_renames, run_backup, seed_monitor, write_fstab, write_rule, write_tree
from tests.test_restore import Terminal, tree
from tests.test_r_scan import root_records  # noqa: F401 (a fixture)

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


@pytest.mark.parametrize('what', ['a_disk_joins', 'a_disk_is_dropped_and_mounted_again'])
def test_a_vaults_pool_that_changed_before_the_copies_is_said_and_the_same_restore_run_again_ends_it(tmp_path, fake_pool, capsys, monkeypatch, what):
	# The pool is held to what it was before the versions were listed. FAILS where a disk that is back by the copies counts as if it had never been away: while the versions were read it can have hidden the newest one, and an older
	# one would come back, exit 0, with no word. Nothing is left to do by hand: the same restore run again ends with exit 0
	job, a = pooled_job(tmp_path, fake_pool)
	choose = rv.choose_version
	def picking(*args, **kwargs):
		if what == 'a_disk_joins':
			fake_pool.come_back(job.vault, fake_pool.add_mount(str(tmp_path / 'disks' / 'c')))
		else:
			fake_pool.drop(a)
			fake_pool.add_mount(a)
		return choose(*args, **kwargs)
	monkeypatch.setattr(rv, 'choose_version', picking)
	dest = tmp_path / 'out'
	dest.mkdir()
	code, out, err = command(tmp_path, capsys, 'restore', '--version', '1', os.path.join(job.monitor, 'd'), str(dest))
	disk = a if what != 'a_disk_joins' else os.path.realpath(tmp_path / 'disks' / 'c')
	assert (code, err) == (1, f'Warning: disk {disk} of pool {job.vault} was mounted again during this step: {job.job_vault} may be incomplete\n'), out
	assert restored_names(str(dest)) == ['d', f'd/{rv.RESTORE_MARKER_NAME}', 'd/a']
	monkeypatch.setattr(rv, 'choose_version', choose)
	code, out, err = command(tmp_path, capsys, 'restore', os.path.join(job.monitor, 'd'), str(dest))
	assert (code, 'incomplete' in err + out) == (0, False), (out, err)
	assert restored_names(str(dest)) == ['d', 'd/a']


@pytest.mark.parametrize('gone', ['dropped_and_mounted_again', 'taken_off_the_list'])
@pytest.mark.parametrize('way', ['picker', 'at'])
def test_a_disk_that_goes_while_the_versions_are_read_is_said_whichever_version_that_leaves_to_pick(tmp_path, fake_pool, capsys, monkeypatch, way, gone):
	# FAILS [dropped_and_mounted_again] where the pool is held to what it is at the copies: the disk is back by then, and the older version, all that was read while it was away, comes back with exit 0 and no word
	# ( [taken_off_the_list] is what the guard was built for ). The stand-in pool hides no file: what the disk holds of the newest version is taken out while the versions are read
	job, a = pooled_job(tmp_path, fake_pool)
	held = os.path.join(rv.list_versions(job.job_vault)[-1].path, 'keep')
	name = 'restore_candidates' if way == 'picker' else 'choose_version'
	read = getattr(rv, name)
	def while_away(*args, **kwargs):
		if gone == 'taken_off_the_list':
			fake_pool.leave(job.vault, a)
		else:
			fake_pool.drop(a)
		os.rename(held, tmp_path / 'held')
		try:
			return read(*args, **kwargs)
		finally:
			os.rename(tmp_path / 'held', held)
			if gone == 'dropped_and_mounted_again':
				fake_pool.mount(a)
	argv = ['restore', os.path.join(job.monitor, 'keep'), *(['--at', '2035-01-01'] if way == 'at' else [])]
	def restore(into):
		if way == 'picker':
			monkeypatch.setattr(sys, 'stdin', Terminal('1\n'))
		os.mkdir(tmp_path / into)
		return (*command(tmp_path, capsys, *argv, str(tmp_path / into)), (tmp_path / into / 'keep').read_text())
	monkeypatch.setattr(rv, name, while_away)
	code, out, err, got = restore('out')
	assert (code, got) == (1, 'k0') and f'Warning: disk {a} ' in err and 'may be incomplete' in err, (code, got, err)
	monkeypatch.setattr(rv, name, read)
	if gone == 'taken_off_the_list':
		fake_pool.come_back(job.vault, a)
	code, out, err, got = restore('again')
	assert (code, got) == (0, 'k1') and 'incomplete' not in err, (code, got, err)


def test_history_asks_the_vaults_pool_again_once_it_has_listed(tmp_path, fake_pool, capsys, monkeypatch):
	# FAILS where history asks the pool only before it lists: a disk that goes meanwhile takes what it holds along with no error, and the path is said never backed up, exit 0, with no word
	job, a = pooled_job(tmp_path, fake_pool)
	read = rv.versions_of_a_batch
	def reading(*args, **kwargs):
		versions = read(*args, **kwargs)
		fake_pool.drop(a)
		return versions
	monkeypatch.setattr(rv, 'versions_of_a_batch', reading)
	code, out, err = command(tmp_path, capsys, 'history', os.path.join(job.monitor, 'gone'))
	assert err == f'Warning: disk {a} of pool {job.vault} is not mounted: {job.job_vault} may be incomplete\n' and code == 1, (code, out, err)
	code, out, err = command(tmp_path, capsys, 'history', os.path.join(job.monitor, 'keep'))
	assert code == 1 and err.count('may be incomplete') == 1, (code, out, err)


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
# read), fstab that cannot be read (what it names is refuse_hidden_restore()'s from round 0.56.3), and rename's policy (func.rename; until round
# 0.56.3 category.action's), judged by the wait's rule; the refusal prints the wait's reason in one frame, before anything is moved. It does not ask
# the create policy or the daemon's record of a pool's disks, and it goes on where the mount table cannot be read (no pool is named) and where a mergerfs gives no modes, to the restore's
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


def policies_reason(pool, actions):
	'''The job vault wait's reason where the pool's action policies are actions, one of which acts on one disk.'''
	acts = 'a rename, a link, a removal, or a change of a mode, an owner, times or extended attributes'
	return (f"the action policies of pool {pool} are {actions}, of which one may act on a folder's part on one disk only ({acts}): waiting for it "
		f'({policies_way_out(pool)})')


def policies_way_out(pool):
	return (f"setfattr -n user.mergerfs.category.action -v epall {shlex.quote(pool + '/.mergerfs')}, and category.action=epall in the pool's mount "
		"options, after any func. option of that category; epall is mergerfs's default")


def rename_policy_refusal(target, pool, policy):
	'''The refusal of a folder's move aside where the pool's policy for a rename is policy.'''
	does = 'refuses a rename' if policy == 'erofs' else "may act on a folder's part on one disk only"
	return refusal(target, pool, f'the rename policy of pool {pool} is {policy}, which {does} ({policies_way_out(pool)})').replace(", as the job vault's wait words it", '')


def read_only_reason(target, pool, disk, branch=True):
	'''The job vault wait's reason where disk, a branch of the pool's list (branch) or a disk mounted below one, is read-only and holds part of target.'''
	way_out = (f"mount -o remount,rw {disk}, or its mode set back to RW in user.mergerfs.branches; an NTFS disk that Windows left hibernated is "
		"mounted read-only: end the hibernation, or take the disk out of the pool's list and mount the pool again" if branch else
		f'mount -o remount,rw {disk}; an NTFS disk that Windows left hibernated is mounted read-only: end the hibernation')
	return f'disk {disk} of pool {pool} is read-only and holds part of {target}: waiting for it to be writable ({way_out})'


def read_only_refusal(target, pool, disk, branch=True):
	'''The refusal of a folder's move aside where disk is read-only and holds part of target (read_only_reason()).'''
	return refusal(target, pool, read_only_reason(target, pool, disk, branch))


@pytest.mark.parametrize('option, value', [('func.rename', 'epmfs'), ('category.action', 'erofs')], ids=['acts on one disk', 'erofs refuses'])
def test_in_place_onto_a_pool_whose_action_policy_is_not_all_or_epall_is_refused_before_the_move(option, value, job, tmp_path, capsys, fake_pool, monkeypatch):
	# FAILS: 0.56.1 moves one disk's part aside and says '<target> was taken meanwhile, ...', and its 9e8215c successor said so after the move,
	# with the long line (the stand-in splits the rename in both cases, as epmfs does; a real erofs refuses the rename with EROFS, pool-P1, which
	# 0.56.1 prints as its own error); 907c45d's frame ended "put the pool right as that says". A folder with parts on both disks restored
	# --in-place: exit 1 with rename's policy as the reason (before a version is picked the move alone is known), no rename through
	# the pool, every part where it was. Then the policies set to epall, the restore's run again exits 0 with one folder moved aside holding all
	a, b, target = in_place_on_the_pool(job, fake_pool)
	pool = os.path.realpath(job.monitor)
	fake_pool.set_option(job.monitor, option, value)
	with monkeypatch.context() as patched:
		_, through = recording_renames(patched, job.monitor, [a, b], through='one disk')
		code, out, err = in_place(job, tmp_path, capsys)
	assert err == rename_policy_refusal(target, pool, value)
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
	# a pin of behaviour (Task 14's review, tests-restore-pool-2 3, the re-review's O1: on 2086fe7 it fails at the refusal's text alone, its frame and its
	# reason (category.action's list then), which later commits changed, and passes in behaviour), the case spec section 5 keeps refused though its
	# rename would be whole: the folder's parts all sit on disk a, and rename acts on one disk (func.rename=epmfs): which disks hold the folder is
	# not looked at, so it is refused for that policy, nothing moved; then the policies set to epall, the same restore exits 0 with one folder moved
	# aside holding all
	a, b, target = in_place_on_the_pool(job, fake_pool)
	shutil.rmtree(os.path.join(b, 'proj'))
	pool = os.path.realpath(job.monitor)
	fake_pool.set_option(job.monitor, 'func.rename', 'epmfs')
	with monkeypatch.context() as patched:
		_, through = recording_renames(patched, job.monitor, [a, b], through='one disk')
		code, out, err = in_place(job, tmp_path, capsys)
	assert err == rename_policy_refusal(target, pool, 'epmfs')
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
	The pool made one a restore --in-place refuses a folder's move on (disk b of the pool at pool, the one holding part of the folder, or the pool's own reads;
	broken, a MonkeyPatch the test undoes before the pool is put right): the lines a restore --in-place of target prints for it, and what puts the pool right
	again. The job vault's wait holds for each state but one, rename's own policy unread (the wait does not read it). The wait's reason is printed in its
	frame, but where the restore refuses first in its own words: at its first question (round 0.56.3), or, the branch list unread, at its look at the way.
	'''
	if how == 'disk not mounted':
		fake_pool.drop(b)
		return branches_text(target, pool, [b]), lambda: fake_pool.mount(b)
	if how in ('f2fs disk failed', 'disk cannot be read'):
		# an f2fs disk that stopped on an error stays mounted and answers statx, with its checkpoint's error flag set; an xfs one fails statx
		fake_pool.fail_disk(b)
		reason = (f'disk {b} of pool {pool} has failed: its f2fs checkpoint reports an error' if how == 'f2fs disk failed'
			else f'disk {b} of pool {pool} cannot be read: Input/output error')
		return with_way_out(refusal(target, pool, reason), target, pool, [b]), lambda: fake_pool.recover(b)
	if how == 'branch list cannot be read':
		fake_pool.unreadable(pool)
		return (f'Not restoring to {target}: the disks of mergerfs pool {pool} cannot be listed (Operation not supported), so whether another user can change the way '
			'there cannot be told. This run changed nothing: once they can be, run the restore again, or restore into a folder off the pool\n'), lambda: fake_pool.unreadable_pools.pop(pool)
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
		return with_way_out(refusal(target, pool, f'disk {b} of pool {pool} cannot be read: Permission denied'), target, pool, [b]), lambda: None
	if how == "fstab names the folder's place":
		# a disk fstab names at the folder's own place in the pool's view (not under a disk of the pool), not mounted: the wait's first rule
		# (vault_disk_problem()), which pool_state() asks only of a point under a disk of the pool; from round 0.56.3 the restore's first question
		place = os.path.join(pool, 'proj')
		write_fstab(place)
		return hidden_text(target, place), lambda: os.remove(rv.FSTAB_PATH)
	if how == 'fstab cannot be read':
		os.makedirs(rv.FSTAB_PATH)
		return refusal(target, pool, f'{rv.FSTAB_PATH} cannot be read: {os.strerror(errno.EISDIR)}'), lambda: os.rmdir(rv.FSTAB_PATH)
	if how == "rename's policy cannot be read":
		fake_pool.set_option(pool, 'func.rename', errno.EIO)
		return (refusal(target, pool, f'the rename policy of pool {pool} cannot be read: Input/output error').replace(", as the job vault's wait words it", ''),
			lambda: fake_pool.set_option(pool, 'func.rename', 'epall'))
	if how == 'category.action not answered':
		# a mergerfs too old for it answers ENODATA
		fake_pool.set_option(pool, 'category.action', errno.ENODATA)
		return (refusal(target, pool, f"pool {pool} does not answer category.action (a mergerfs too old for it), so whether a change takes every disk's part is not known: "
			'waiting'), lambda: fake_pool.set_option(pool, 'category.action', 'epall'))
	raise ValueError(how)


@pytest.mark.parametrize('how', ['disk not mounted', 'f2fs disk failed', 'disk cannot be read', 'branch list cannot be read', 'modes cannot be read',
	'branch cannot be looked at', "fstab names the folder's place", 'fstab cannot be read', "rename's policy cannot be read", 'category.action not answered'])
def test_in_place_onto_a_pool_the_job_vault_wait_holds_for_is_refused_before_the_move(how, job, tmp_path, capsys, fake_pool, monkeypatch):
	# FAILS: [all] on 907c45d at the frame's old ending ("put the pool right as that says", where most of these reasons give no way out).
	# [fstab names the folder's place] 907c45d asks pool_state(), whose fstab rule takes only points under a disk of the pool, so it goes on:
	# the stand-in splits the move, and the restore writes under the bare mount point, hidden once the disk is mounted (reasoned, not run).
	# [the others] 4676cfa read only the read-only disks and the action policies it could read, and went on where pool_state() named a problem or
	# the policies could not be had: the stand-in splits as a pool does with a disk it passes over (or gives nothing of), 0.56.1's "taken
	# meanwhile" line follows after a move of the other disk's part, and (for a disk not mounted or failed, reasoned, not run) the hidden part
	# merges with the restored folder when the disk is back. The restore refuses before the move in each state, mostly as the wait holds, with its reason in
	# the frame (not for rename's own policy unread, nor the branch list): no rename through the pool, every part where it was; then the pool put right, the
	# same restore exits 0, one aside holding all. From round 0.56.3 [disk not mounted] and [fstab names the folder's place] are refused by the restore's first question, with its texts,
	# and [fstab cannot be read] before a version is picked, so without that question's line, which the look under the restore lock says; and the
	# three with a disk the pool cannot use, [f2fs disk failed], [disk cannot be read] and [branch cannot be looked at], end with that question's way out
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
	with pytest.raises(rv.CommandError, match='which may act on a folder'):
		rv.refuse_pool_split(target)
	def unreadable():
		raise OSError(errno.EIO, os.strerror(errno.EIO))
	monkeypatch.setattr(rv, 'read_mount_table', unreadable)
	rv.refuse_pool_split(target)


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
# here changes nothing, and most walk its way out with the same restore to its end. The stand-in pool has no union: ShownPool makes its view what
# its listed disks hold between them, and what a restore writes lands in the view alone, so which disk a real pool picks is the VM's
# (tests/test_pool_writer.py)

V0_TREE = {'proj/a.txt': 'a-v0', 'proj/sub/b.txt': 'b-v0', 'keep.txt': 'k-v0'}
V0_LINK, LINK_NOW = '/nowhere-v0', '/nowhere-now'
PROJ_V0 = {'a.txt': 'a-v0', 'sub/': None, 'sub/b.txt': 'b-v0', 'link': ('->', V0_LINK)}
IN_PLACE = ('--in-place', '--version', '0')


def by_link(name):
	'''What the bracket of such a line says after "names it" where fstab names the point by name, a link that leads there; nothing for None.'''
	return '' if name is None else f' as {name}, which leads there by a link'


def hidden_text(target, point, name=None):
	'''The line a restore to target is refused with where nothing is mounted at point, which fstab names, or, given name, names by a link of that name.'''
	return (f'Not restoring to {target}: {point} is not mounted ({rv.FSTAB_PATH} names it{by_link(name)}), so what is restored in it would be hidden once it is. This run '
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
	A stand-in pool at the folder at (the monitored one, mostly) over branches (FakePool.add()'s, a, b, ... their real paths in disks), whose view is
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


# each form of a restore onto the pool: the path restored and where it goes, below the pool, and the arguments after it (None: into a destination, as form_on() gives them)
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


# what a refusal of an --accept run says after its way out: what each way of running it again does with what was moved away
KEPT = ': --accept keeps the folder without what was moved away; without --accept it is copied again from the version, and so is every file changed there since'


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
		assert (code, out, err) == (rv.EXIT_USAGE, '', f'Not restoring in place: {os.path.dirname(target)} is not a folder now; make that folder, or restore it in place '
			'first, or restore into a folder\n')
		return
	assert code == 0, (code, out, err)
	# the whole job says on stderr where it writes, as before
	assert err == '' if form != 'the_whole_job' else err.startswith(f'Restoring the whole job into {target} from V') and f', on the filesystem mounted at {pool.pool} ' in err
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


def inside_text(target, point, name=None):
	'''The line a restore to target is refused with where nothing is mounted at point, which fstab names inside what is restored; name as hidden_text() takes it.'''
	return (f'Not restoring to {target}: {point} is not mounted ({rv.FSTAB_PATH} names it{by_link(name)}), so what is restored in it would be hidden once it is. This run '
		f'changed nothing: restore into a folder elsewhere, or take its line out of {rv.FSTAB_PATH}, if that disk is gone for good, and run the restore again\n')


def restore_around_a_point(form, where, job, tmp_path, fake_pool):
	'''
	A restore, in a form of FORMS, of V0_TREE's proj/sub among others, off a pool, onto a pool of disks a and b, or onto a pool whose first disk is a pool of its own, of ia and ib:
	(its arguments, its target, the folder proj/sub goes to, on disk b, or ib, where it is one below a disk of the pool, the folders a refusal leaves as they are).
	'''
	inner = None
	if where == 'off_a_pool':
		v0_of(job)
		dest = str(tmp_path / 'dest')
		os.mkdir(dest)
		if form == 'the_whole_job':
			emptied(job.monitor)
		elif form in ('accept', 'picked_up'):
			unfinished_at(job, os.path.join(dest, 'proj'))
		rel, place, options = FORMS[form]
		top = os.path.realpath(job.monitor if options is not None else dest)
		argv = (os.path.join(job.monitor, rel) if rel else job.monitor, *(options or (dest, '--version', '0', *(['--accept'] if form == 'accept' else []))))
		target = os.path.join(top, os.path.basename(place)) if place else top
		return argv, target, os.path.join(target, 'proj/sub' if form == 'the_whole_job' else 'sub'), (job.monitor, dest)
	if where == 'below_a_disk_of_a_pool_in_the_pool':
		v0_of(job)
		inner = ShownPool(fake_pool, str(tmp_path / 'inner'), ['ia', 'ib'])
		disk = fake_pool.add_mount(str(tmp_path / 'mnt' / 'oc'))
		pool = ShownPool(fake_pool, job.monitor, [inner.pool, disk], fstype=None)
		pool.hold(disk, {'proj/a.txt': 'a-now', 'out/': None})
		disks, below = (disk, inner.pool), inner.disks[1]
	else:
		pool, a, b = two_disks(job, fake_pool)
		disks, below = (a, b), b if where == 'below_a_disk_of_the_pool' else pool.pool
	argv, target = form_on(job, pool, disks, form)
	at = os.path.relpath(os.path.join(target, 'proj/sub' if form == 'the_whole_job' else 'sub'), pool.pool)
	return argv, target, os.path.join(below, at), (pool.pool, *disks, *(inner.disks if inner else ()))


@pytest.mark.parametrize('way', ['its_line_taken_out', 'elsewhere'])
@pytest.mark.parametrize('where', ['off_a_pool', 'in_the_pools_view', 'below_a_disk_of_the_pool', 'below_a_disk_of_a_pool_in_the_pool'])
@pytest.mark.parametrize('form', ['a_destination', 'a_folder', 'the_whole_job', 'picked_up'])
def test_a_disk_fstab_names_inside_what_is_restored_is_refused_where_the_version_holds_files_of_it(form, where, way, job, tmp_path, capsys, fake_pool, monkeypatch):
	# FAILS: 0.56.3 exits 0 in each, proj/sub/b.txt in the bare mount point, hidden once the disk is mounted. fstab names a point below the target, or below its
	# place on a disk of the pool, nothing mounted there, and the version holds a file in it: refused under the lock, nothing changed; its line taken out of fstab, as for a disk gone
	# for good, the same restore exits 0, and so does one into a folder elsewhere
	argv, target, point, unchanged = restore_around_a_point(form, where, job, tmp_path, fake_pool)
	write_fstab(point)
	patch = (monkeypatch, job.monitor, [disk for disk in unchanged[1:]]) if where != 'off_a_pool' and form == 'a_folder' else None
	before = stamps(*unchanged, job.vault)
	code, out, err = restoring(job, tmp_path, capsys, *argv, patch=patch)
	# the whole job says first where it would write
	assert (code, out) == (rv.EXIT_COMMAND_FAILED, '') and err.splitlines(keepends=True)[-1] == inside_text(target, point), (code, out, err)
	assert len(err.splitlines()) == (2 if form == 'the_whole_job' else 1) and stamps(*unchanged, job.vault) == before
	if way == 'elsewhere':
		(tmp_path / 'elsewhere').mkdir()
		code, out, err = restoring(job, tmp_path, capsys, os.path.join(job.monitor, 'proj'), str(tmp_path / 'elsewhere'), '--version', '0')
		assert (code, err) == (0, '') and tree(str(tmp_path / 'elsewhere' / 'proj')) == PROJ_V0, (code, out, err)
		return
	write_fstab()
	code, out, err = restoring(job, tmp_path, capsys, *argv, patch=patch)
	assert code == 0, (code, out, err)
	assert_restored(form, target)


@pytest.mark.parametrize('where', ['off_a_pool', 'below_a_disk_of_the_pool'])
def test_a_restore_refused_for_a_disk_not_mounted_gives_the_name_fstab_has(where, job, tmp_path, capsys, fake_pool):
	# FAILS on 0.56.4: (/etc/fstab names it), where fstab has the link's name alone, so its line to take out is not found. fstab names a point at or above the
	# target, or above its place on a disk of the pool, by a link that leads there; its line taken out, the same restore exits 0
	if where == 'off_a_pool':
		v0_of(job)
		point = os.path.join(os.path.realpath(tmp_path), 'mnt', 'usb')
		os.makedirs(point)
		unchanged, dest = (point,), point
	else:
		pool, a, b = two_disks(job, fake_pool)
		point, unchanged, dest = os.path.join(b, 'out'), (pool.pool, a, b), os.path.join(pool.pool, 'out')
	link = str(tmp_path / 'link')
	os.symlink(point, link)
	argv = (os.path.join(job.monitor, 'proj'), dest, '--version', '0')
	write_fstab(link)
	refused(job, tmp_path, capsys, hidden_text(os.path.join(dest, 'proj'), point, link), unchanged, *argv)
	write_fstab()
	code, out, err = restoring(job, tmp_path, capsys, *argv)
	assert (code, err) == (0, ''), (code, out, err)
	assert_restored('a_destination', os.path.join(dest, 'proj'))


@pytest.mark.parametrize('first', ['the_place', 'a_link'])
def test_of_two_disks_inside_what_is_restored_the_first_fstab_names_is_said(first, job, tmp_path, capsys, fake_pool):
	# FAILS on 0.56.4: [a_link] (/etc/fstab names it), where fstab has the link's name alone; [the_place] pin: the file's order decides, whatever leads where
	v0_of(job, {**V0_TREE, 'proj/more/c.txt': 'c-v0'})
	dest = tmp_path / 'dest'
	dest.mkdir()
	target, link = os.path.join(os.path.realpath(dest), 'proj'), str(tmp_path / 'link')
	place, led_to = os.path.join(target, 'more'), os.path.join(target, 'sub')
	os.symlink(led_to, link)
	write_fstab(*((place, link) if first == 'the_place' else (link, place)))
	refused(job, tmp_path, capsys, inside_text(target, place) if first == 'the_place' else inside_text(target, led_to, link), (str(dest),),
		os.path.join(job.monitor, 'proj'), str(dest), '--version', '0')


@pytest.mark.parametrize('case', ['the_version_holds_nothing_there', 'the_version_holds_the_folder_empty', 'the_disk_is_mounted', 'accept'])
@pytest.mark.parametrize('where', ['off_a_pool', 'below_a_disk_of_the_pool'])
def test_a_disk_fstab_names_inside_what_is_restored_that_gets_nothing_is_not_asked(where, case, job, tmp_path, capsys, fake_pool):
	# pin: goes on, as on 0.56.3. Nothing of the version lands in the point fstab names, or its disk is mounted (by an unfinished restore's own folder), or --accept, which copies nothing
	if case == 'the_version_holds_the_folder_empty':
		os.makedirs(os.path.join(job.monitor, 'proj', 'empty'))
	argv, target, point, _ = restore_around_a_point({'the_disk_is_mounted': 'picked_up', 'accept': 'accept'}.get(case, 'a_destination'), where, job, tmp_path, fake_pool)
	name = {'the_version_holds_nothing_there': 'none', 'the_version_holds_the_folder_empty': 'empty'}.get(case, 'sub')
	point = os.path.join(os.path.dirname(point), name)
	write_fstab(point)
	if case == 'the_disk_is_mounted':
		fake_pool.add_mount(point)
	code, out, err = restoring(job, tmp_path, capsys, *argv)
	assert (code, err) == (0, ''), (code, out, err)
	assert tree(target) == ({'a.txt': 'a-v0'} if case == 'accept' else {**PROJ_V0, 'empty/': None} if case == 'the_version_holds_the_folder_empty' else PROJ_V0)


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
	# folder in place on a pool is refused for fstab before a version is picked, with no Warning line: the test of the job vault's wait, above)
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


@pytest.mark.parametrize('what', ['the_monitored_folder', 'the_destination'])
def test_a_target_that_leads_elsewhere_under_the_lock_is_refused(what, job, tmp_path, capsys, monkeypatch):
	# FAILS: restored into the folder the path leads to by then. The folder moved and a link to another left in its place: the monitored one while the whole job's
	# confirmation is open, the destination while a version is picked
	v0_of(job)
	other = os.path.join(os.path.realpath(tmp_path), 'other')
	os.makedirs(other)
	if what == 'the_monitored_folder':
		emptied(job.monitor)
		folder, name = os.path.realpath(job.monitor), 'confirm_whole_job_in_place'
		argv, asked, leads = (job.monitor, *IN_PLACE, '--yes'), folder, other
	else:
		folder, name = os.path.join(os.path.realpath(tmp_path), 'first'), 'choose_version'
		os.makedirs(folder)
		argv = (os.path.join(job.monitor, 'proj'), folder, '--version', '0')
		asked, leads = os.path.join(folder, 'proj'), os.path.join(other, 'proj')
	real = getattr(rv, name)

	def meanwhile(*args, **kwargs):
		found = real(*args, **kwargs)
		os.rename(folder, folder + '.moved')
		os.symlink(other, folder)
		return found
	monkeypatch.setattr(rv, name, meanwhile)
	code, out, err = command(tmp_path, capsys, 'restore', *argv)
	assert (code, out) == (rv.EXIT_COMMAND_FAILED, ''), (code, out, err)
	assert f'asked about {asked}, and {leads} would be written now' in err, err
	assert os.listdir(other) == [] and os.listdir(folder + '.moved') == []


def test_a_monitored_path_that_is_a_link_is_restored_where_it_led_when_asked(job, tmp_path, capsys, monkeypatch):
	# pin: the rule's monitored path is resolved once, as the rules are loaded, so the link turned while the confirmation is open changes nothing
	v0_of(job)
	emptied(job.monitor)
	first, other = (os.path.join(os.path.realpath(tmp_path), name) for name in ('first', 'other'))
	os.rename(job.monitor, first)
	os.symlink(first, job.monitor)
	os.makedirs(other)
	real = rv.confirm_whole_job_in_place

	def meanwhile(*args, **kwargs):
		found = real(*args, **kwargs)
		os.unlink(job.monitor)
		os.symlink(other, job.monitor)
		return found
	monkeypatch.setattr(rv, 'confirm_whole_job_in_place', meanwhile)
	# typed by the path the rule was loaded as: the link itself is no job's path
	code, out, err = command(tmp_path, capsys, 'restore', first, *IN_PLACE, '--yes')
	assert os.listdir(other) == [], (code, out, err)
	assert code == 0 and os.path.isdir(os.path.join(first, 'proj')), (code, out, err)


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
	# [does_not_name_it] pin: goes on, as on 0.56.2, with no line: nothing tells that folder from one of a mounted disk listed on purpose (reference line 77)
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
# restore lock. A move of one disk's copy of a link, a FIFO or a node is told where the pool shows the copy left: the restore does not write over it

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


def entry_on_disks(job, fake_pool, kind, names):
	'''
	V0 of proj/a.txt and proj/entry, a link or a FIFO (ENTRIES[kind]); the entry changed and backed up no more; then the monitored folder a pool of the disks
	names, each holding proj/entry as it is now. (The disks, the entry's path, the pool's folder, the target as the restore builds it.)
	'''
	v0, now = ENTRIES[kind]
	seed_monitor(job, {'proj/a.txt': 'a-v0'})
	place = os.path.join(job.monitor, 'proj', 'entry')
	put_entry(place, v0)
	run_backup(job)
	write_rule(job)
	os.unlink(place)
	put_entry(place, now)
	disks = fake_pool.add(job.monitor, names)
	for disk in disks:
		os.mkdir(os.path.join(disk, 'proj'))
		put_entry(os.path.join(disk, 'proj', 'entry'), now)
	pool = os.path.realpath(job.monitor)
	return disks, place, pool, os.path.join(pool, 'proj', 'entry')


def entries_on(disks):
	'''What each disk of disks holds in proj, each entry as entry_at() reads it.'''
	return [{name: entry_at(os.path.join(disk, 'proj', name)) for name in os.listdir(os.path.join(disk, 'proj'))} for disk in disks]


def appeared_again(target):
	'''The line of a restore in place that moved what was at target aside and finds another disk's copy at the name.'''
	return f'{target} appeared while restoring; left untouched; run the restore again to move that aside too'


@pytest.mark.parametrize('kind', ENTRIES)
@pytest.mark.parametrize('beside', ['a_one_disk_rename', 'a_read_only_disk'])
def test_in_place_of_anything_but_a_folder_or_a_file_on_two_disks_loses_nothing(kind, beside, job, tmp_path, capsys, fake_pool, monkeypatch):
	# FAILS: refused, a link by the folder it is in and a FIFO by its own path, for the action policies, or for the read-only disk. A link, or a FIFO, on
	# both disks of the pool, as a create policy of all or epall puts it: the first run moves one disk's copy aside, finds the other's at the name, and says so
	# and to run the restore again, exit 1; the same restore again moves that one aside too and exits 0, every disk's old copy under a name aside.
	# [a_read_only_disk] The runs after the first end at the read-only disk's own error, exit 1, until it is writable, and then exit 0. A node needs root:
	# tests/test_pool_writer.py, in the test VM
	v0, now = ENTRIES[kind]
	(a, b), place, pool, target = entry_on_disks(job, fake_pool, kind, ['a', 'b'])
	if beside == 'a_one_disk_rename':
		fake_pool.set_option(job.monitor, 'category.action', 'epall,epmfs')
	else:
		fake_pool.set_read_only(b)
	through = entry_renames(monkeypatch, fake_pool, pool, [a, b], one_disk=beside == 'a_one_disk_rename')
	code, out, err = command(tmp_path, capsys, 'restore', place, *IN_PLACE)
	assert code == rv.EXIT_COMMAND_FAILED and f'FAILED proj/entry: {appeared_again(target)}\n' in err, (code, out, err)
	[first] = moved_aside(target)
	assert out.splitlines()[0] == f'Moved {target} aside to {first}'
	split = [{os.path.basename(first): now}, {'entry': now}]
	assert entries_on((a, b)) == split and entry_at(target) == now
	if beside == 'a_read_only_disk':
		for _ in range(2):
			code, out, err = command(tmp_path, capsys, 'restore', place, *IN_PLACE)
			assert (code, out) == (rv.EXIT_COMMAND_FAILED, '') and err.startswith(f'Cannot move {target} aside: [Errno {errno.EROFS}] '), (code, out, err)
			assert entries_on((a, b)) == split and moved_aside(target) == [first]
		fake_pool.set_read_only(b, False)
	code, out, err = command(tmp_path, capsys, 'restore', place, *IN_PLACE)
	assert (code, err) == (0, ''), (code, out, err)
	[second] = [aside for aside in moved_aside(target) if aside != first]
	assert entries_on((a, b)) == [{os.path.basename(first): now}, {os.path.basename(second): now}] and entry_at(target) == v0
	assert len(through) == (2 if beside == 'a_one_disk_rename' else 4) and fake_pool.option_reads == []


@pytest.mark.parametrize('kind', ENTRIES)
def test_in_place_of_a_link_or_a_fifo_on_three_disks_takes_one_run_a_copy_each_saying_to_run_again(kind, job, tmp_path, capsys, fake_pool, monkeypatch):
	# FAILS: the line says nothing of what to do next ("appeared while restoring; left untouched"). A link, or a FIFO, on three disks of the pool under a rename
	# that picks one disk: each run moves one disk's copy aside, the first two find another at the name and say to run the restore again, exit 1, and the third
	# puts V0 there and exits 0, each disk's old copy under a name aside
	v0, now = ENTRIES[kind]
	disks, place, pool, target = entry_on_disks(job, fake_pool, kind, ['a', 'b', 'c'])
	fake_pool.set_option(job.monitor, 'category.action', 'epall,epmfs')
	through = entry_renames(monkeypatch, fake_pool, pool, disks, one_disk=True)
	asides = []
	for run in range(3):
		code, out, err = command(tmp_path, capsys, 'restore', place, *IN_PLACE)
		[new] = [aside for aside in moved_aside(target) if aside not in asides]
		asides.append(new)
		assert out.splitlines()[0] == f'Moved {target} aside to {new}', (run, out, err)
		if run < 2:
			assert code == rv.EXIT_COMMAND_FAILED and f'FAILED proj/entry: {appeared_again(target)}\n' in err, (run, code, out, err)
			assert entry_at(target) == now
		else:
			assert (code, err) == (0, ''), (code, out, err)
	assert entries_on(disks) == [{os.path.basename(aside): now} for aside in asides] and entry_at(target) == v0
	assert len(through) == 3 and fake_pool.option_reads == []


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


def with_way_out(line, target, pool, branches, named=None):
	'''line, a refusal()'s, ending with the way out of branches_text() for branches of the pool.'''
	return f'{line[:-1]}; {branches_text(target, pool, branches, named=named).split("; ")[1]}\n'


def not_mounted_refusal(target, pool, branches, named=None):
	'''
	The line a restore in place of the folder target is refused with where the job vault's wait counts branches of the pool as not mounted: that reason in
	refusal()'s frame, then the way out of branches_text().
	'''
	many = len(branches) > 1
	line = refusal(target, pool, f'disk{"s" if many else ""} {", ".join(branches)} of pool {pool} {"are" if many else "is"} not mounted')
	return with_way_out(line, target, pool, branches, named=named)


@pytest.mark.parametrize('fstype', ['f2fs', 'xfs'])
def test_a_folder_in_place_beside_a_failed_disk_is_taken_out_by_the_command_it_prints(fstype, job, tmp_path, capsys, fake_pool, monkeypatch):
	# FAILS: refused, "has failed ... once that is put right, run the restore again" (or "cannot be read ..."), with no way out: a disk that died is not
	# put right. A disk that has died and stays mounted: an f2fs one answers statx and its checkpoint reports an error, an xfs one fails statx with EIO.
	# The refusal gives the command of the restore's first question; taken out by it, the same restore exits 0, one folder aside holding what disk a held,
	# disk b untouched
	pool, a, b = two_disks(job, fake_pool, fstype=fstype)
	fake_pool.fail_disk(b)
	argv, target = (os.path.join(job.monitor, 'proj'), *IN_PLACE), os.path.join(pool.pool, 'proj')
	reason = (f'disk {b} of pool {pool.pool} has failed: its f2fs checkpoint reports an error' if fstype == 'f2fs'
		else f'disk {b} of pool {pool.pool} cannot be read: Input/output error')
	text = with_way_out(refusal(target, pool.pool, reason), target, pool.pool, [b])
	refused(job, tmp_path, capsys, text, (pool.pool, a, b), *argv, patch=(monkeypatch, job.monitor, [a, b]))
	pool.run_command_of(text)
	assert fake_pool.pools[pool.pool] == [a]
	held = tree(os.path.join(b, 'proj'))
	code, out, err = restoring(job, tmp_path, capsys, *argv, patch=(monkeypatch, job.monitor, [a]))
	assert (code, err) == (0, ''), (code, out, err)
	assert_restored('a_folder', target)
	[aside] = moved_aside(target)
	assert tree(aside) == {'a.txt': 'a-now', 'link': ('->', LINK_NOW)} and tree(os.path.join(b, 'proj')) == held


@pytest.mark.parametrize('way', ['mounted_again', 'taken_out'])
@pytest.mark.parametrize('out', ['one_disk', 'two_disks', 'an_unmarked_folder_of_a_mounted_disk'])
def test_a_folder_in_place_on_a_pool_of_folders_with_a_disk_out_names_the_way_out_that_ends_it(out, way, job, tmp_path, capsys, fake_pool, monkeypatch):
	# FAILS: refused as here, but with no way out for a disk that has died: "is not mounted ... once that is put right, run the restore again". A pool of
	# marked folders of disks, one disk out, or two of three, each folder gone with its disk: nothing can land there, so a restore goes on but for the move
	# of a folder, whose part on that disk stays behind. The refusal gives the command of the restore's first question; taken out by it, the same restore
	# exits 0, and what the disk holds shows again once it is back and listed; mounted again, it exits 0 with all of what was there in one folder aside.
	# [an_unmarked_folder_...] The wait counts a mounted disk's folder with no marker as not mounted, as it may be the mount point a disk left: the same line,
	# and it ends both ways too, marked in place of mounted. [two_disks] The third disk's folder has a name of glob characters, which the command escapes
	unmarked = out == 'an_unmarked_folder_of_a_mounted_disk'
	if out == 'two_disks':
		pool, disks, branches = folders_of_disks(job, tmp_path, fake_pool, ['media', 'media', 'c\\d [1]'])
	else:
		pool, disks, branches = folders_of_disks(job, tmp_path, fake_pool, [None if unmarked else 'media', 'media'], marked=not unmarked)
	gone, listed = branches[1:], list(fake_pool.pools[pool.pool])
	assert listed == branches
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
	# FAILS: as above, no way out. No branch counts as mounted, so the pool has no other disk, which the way out says it needs. The folders marked, as reference line 77 says,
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


def test_a_pool_is_asked_of_a_folder_that_is_moved_alone(job, fake_pool):
	# FAILS: takes more than the target on 34af180. A pool that would split a move is asked, of the entries on it, for a folder alone: not for a link (to a
	# folder of the pool here), a FIFO, a file, or a name that shows nothing
	a, b, target = in_place_on_the_pool(job, fake_pool)
	fake_pool.set_option(job.monitor, 'func.rename', 'epmfs')
	os.symlink('proj', os.path.join(job.monitor, 'link'))
	os.mkfifo(os.path.join(job.monitor, 'fifo'))
	pool = os.path.realpath(job.monitor)
	for name in ('link', 'fifo', 'proj/a.txt', 'gone'):
		rv.refuse_pool_split(os.path.join(pool, name))
	assert fake_pool.reads == 0 and fake_pool.option_reads == []
	with pytest.raises(rv.CommandError) as refused_with:
		rv.refuse_pool_split(target)
	assert (refused_with.value.message + '\n', refused_with.value.code) == (rename_policy_refusal(target, pool, 'epmfs'), rv.EXIT_COMMAND_FAILED)


def set_as_printed(fake_pool, refusal):
	'''
	The setfattr a refusal gives for the action policies, run on the stand-in pool as printed, split as a shell splits it: the option, the value and the
	control file are the command's, four arguments between the program and the file.
	'''
	[command] = re.findall(r'\((setfattr .*?), and ', refusal)
	program, *options, control = shlex.split(command)
	assert (program, len(options), options[0], options[2], os.path.basename(control)) == ('setfattr', 4, '-n', '-v', rv.MERGERFS_CONTROL_FILE), command
	assert options[1].startswith(fake_pool.OPTION_PREFIX) and os.path.dirname(control) in fake_pool.pools, command
	fake_pool.set_option(os.path.dirname(control), options[1][len(fake_pool.OPTION_PREFIX):], options[3])


@pytest.mark.parametrize('function', ['func.unlink', 'func.truncate', 'func.link', 'func.removexattr', 'func.rmdir', 'func.setxattr', 'func.chmod', 'func.utimens',
	'func.chown'])
def test_a_folder_moved_aside_goes_on_where_a_function_other_than_rename_acts_on_one_disk(function, job, tmp_path, capsys, fake_pool, monkeypatch):
	# FAILS: [func.setxattr, func.chmod, func.utimens, func.chown] refused under the lock; the others pin: exit 0. category.action reads epall,epmfs, but the move
	# is one rename, and what takes the folder's place is handed over on each disk itself: exit 0, the folder moved aside
	pool, a, b = two_disks(job, fake_pool)
	argv, target = form_on(job, pool, (a, b), 'a_folder')
	fake_pool.set_option(job.monitor, function, 'epmfs')
	assert rv.read_pool_option(pool.pool, 'category.action') == 'epall,epmfs'
	code, out, err = restoring(job, tmp_path, capsys, *argv, patch=(monkeypatch, job.monitor, [a, b]))
	assert (code, err) == (0, ''), (code, out, err)
	assert out.startswith(f'Moved {target} aside to ')
	assert_restored('a_folder', target)


@pytest.mark.parametrize('category', ['epall', 'epmfs', 'not_answered'])
def test_a_mergerfs_that_does_not_name_renames_policy_is_judged_by_its_category(category, job, tmp_path, capsys, fake_pool, monkeypatch):
	# pin, for the three. func.rename answers ENODATA, as a mergerfs that does not know the name, so what it does is not known and category.action, which lists
	# every function's policy, decides, in the wait's own words. [epall] The folder is moved aside. [epmfs] func.unlink alone acts on one disk: refused all the
	# same, for the category's list. [not_answered] A mergerfs that answers neither: refused with the wait's text, which has no command. The category answered
	# epall, by the command as printed where there is one, the same restore exits 0
	pool, a, b = two_disks(job, fake_pool)
	fake_pool.set_option(job.monitor, 'func.rename', errno.ENODATA)
	argv, target = form_on(job, pool, (a, b), 'a_folder')
	patch = (monkeypatch, job.monitor, [a, b])
	if category == 'epmfs':
		fake_pool.set_option(job.monitor, 'func.unlink', 'epmfs')
		text = refusal(target, pool.pool, policies_reason(pool.pool, 'epall,epmfs'))
		refused(job, tmp_path, capsys, text, (pool.pool, a, b), *argv, patch=patch)
		set_as_printed(fake_pool, text)
	elif category == 'not_answered':
		fake_pool.set_option(job.monitor, 'category.action', errno.ENODATA)
		refused(job, tmp_path, capsys, refusal(target, pool.pool, f"pool {pool.pool} does not answer category.action (a mergerfs too old for it), so whether a change "
			"takes every disk's part is not known: waiting"), (pool.pool, a, b), *argv, patch=patch)
		fake_pool.set_option(job.monitor, 'category.action', 'epall')
	code, out, err = restoring(job, tmp_path, capsys, *argv, patch=patch)
	assert (code, err) == (0, ''), (code, out, err)
	assert_restored('a_folder', target)


def test_the_printed_setfattr_of_a_pool_whose_path_holds_a_space_ends_the_refusal(tmp_path, fake_pool):
	# FAILS: takes more than the target on 34af180. A folder on a pool whose path holds a space, func.rename epmfs: refused; the command, split as a shell splits
	# it, sets that pool's policies, and the folder is refused no more
	at = os.path.join(os.path.realpath(tmp_path), 'my pool')
	fake_pool.add(at, ['a', 'b'])
	target = os.path.join(at, 'proj')
	os.mkdir(target)
	fake_pool.set_option(at, 'func.rename', 'epmfs')
	with pytest.raises(rv.CommandError) as refused_with:
		rv.refuse_pool_split(target)
	assert refused_with.value.message + '\n' == rename_policy_refusal(target, at, 'epmfs')
	set_as_printed(fake_pool, refused_with.value.message)
	rv.refuse_pool_split(target)


def test_the_command_that_removes_an_unreadable_record_is_quoted(tmp_path, monkeypatch):
	# FAILS: 34af180 prints a path that holds a space bare, which a shell splits in two. The line that stops a backup over a record it cannot read, the vault database lost,
	# gives the command that removes the record: split as a shell splits it, it names the version folder
	newest = str(tmp_path / 'my vault' / 'job' / 'V0_x')
	os.makedirs(newest)
	def unreadable(version_path):
		raise OSError(errno.EIO, os.strerror(errno.EIO), version_path)
	monkeypatch.setattr(rv, 'load_root_meta', unreadable)
	with pytest.raises(rv.JobFailure) as stopped:
		rv.remembered_inner_mounts(SimpleNamespace(inner_mounts=None, path=os.path.join(os.path.dirname(newest), 'manifest')), newest)
	[command] = re.findall(r'\(removing the attribute, (setfattr .*?), lets', stopped.value.reason)
	assert shlex.split(command) == ['setfattr', '-x', rv.ROOT_META_XATTR, newest]


# ---- round 0.56.3, spec D5: a restored folder gets its attributes, mode, times and owner on each disk of its pool that holds a part of it, by calls on that
# part itself (claim_parts(), hand_over_folders()), and through the pool last, whatever the pool's action policies. Under a policy that acts on one disk the
# pool's own calls gave one part them and answered done, and the pool could show the folder with the restore's own mode 0700, root as its owner and the
# restore's time, exit 0 and no word (run in the test VM, 2026-12-21, mergerfs 2.42.0, category.action=epmfs). An unfinished restore whose part of its folder
# on a disk that takes no change now holds something is refused before anything is copied, as what is there could be neither replaced nor handed over

def union_of_folders(monkeypatch, fake_pool, at, lands=None, refuse=errno.EROFS, no_lists=None):
	'''
	What FakePool, with no union, does not show of a restore's folders: from now on each folder made or changed through the pool at the folder at is made or
	changed on its disks as mergerfs 2.42.0 does it (read from its source), the files staying in the pool's view alone:
	- a mkdir makes the folder on each disk lands(its path below the pool) gives (None: on all, a create policy of all), but on a disk that is read-only by its
	  mount or its mode, and first each folder above it that the disk lacks, with the mode the pool shows (clone(disk, path), its clonepath());
	- a change of a folder's mode, times, owner or attributes reaches the parts its function's policy (func.<name>) takes: under all or epall every one, else
	  the last listed alone, never one that is read-only by its mount or its mode (EROFS where that leaves none); the pool then answers as the first listed of them did,
	  and shows the first listed part;
	- such a change made on a part itself runs, or fails with refuse where the part's disk is read-only by its mount;
	- the disk no_lists takes no access lists (ENOTSUP).
	Returns (owners, {part: (uid, gid)} as each was given last, as a test's user can give a folder to no other; clone).
	'''
	pool, owners = os.path.realpath(at), {}
	disks = [os.path.realpath(name) for name in fake_pool.pools[pool]]
	real = {name: getattr(os, name) for name in ('mkdir', 'fchmod', 'chmod', 'utime', 'chown', 'setxattr')}
	def takes(part):
		disk = next(disk for disk in disks if part == disk or part.startswith(disk + '/'))
		return not fake_pool.is_read_only(part) and fake_pool.modes.get(pool, {}).get(disk) != 'RO'
	def clone(disk, rel):
		made = ''
		for name in rel.split('/') if rel else ():
			made = os.path.join(made, name)
			if not os.path.lexists(os.path.join(disk, made)):
				real['mkdir'](os.path.join(disk, made), stat.S_IMODE(os.lstat(os.path.join(pool, made)).st_mode))
	def mkdir(path, mode=0o777, **kwargs):
		real['mkdir'](path, mode, **kwargs)
		made = os.path.join(os.path.realpath(os.path.dirname(path)), os.path.basename(path))
		if made.startswith(pool + '/'):
			rel = os.path.relpath(made, pool)
			for disk in disks if lands is None else lands(rel):
				if takes(disk):
					clone(disk, os.path.dirname(rel))
					if not os.path.lexists(os.path.join(disk, rel)):
						real['mkdir'](os.path.join(disk, rel), mode)
	def parts(rel):
		places = [os.path.normpath(os.path.join(disk, rel)) for disk in disks]
		return [place for place in places if os.path.isdir(place) and not os.path.islink(place)]
	def show(name, rel):
		# what was changed, as the first listed disk's part has it (the search policy ff)
		held, place = parts(rel), os.path.normpath(os.path.join(pool, rel))
		if held and os.path.isdir(place):
			st = os.lstat(held[0])
			if name == 'setxattr':
				for attribute in os.listxattr(held[0]):
					real['setxattr'](place, attribute, os.getxattr(held[0], attribute))
			if name == 'utime':
				real['utime'](place, ns=(st.st_atime_ns, st.st_mtime_ns))
			elif name != 'chown':
				real['chmod'](place, stat.S_IMODE(st.st_mode))
	def changing(name):
		call = real['chmod' if name == 'fchmod' else name]
		policy = 'func.' + {'fchmod': 'chmod', 'utime': 'utimens'}.get(name, name)
		def give(where, part, *args, **kwargs):
			if name == 'chown':
				owners[part] = args
				if args[0] != os.geteuid():
					return
			if no_lists is not None and name == 'setxattr' and args[0] == rv.ACCESS_LIST and (part + '/').startswith(os.path.realpath(no_lists) + '/'):
				raise OSError(errno.ENOTSUP, os.strerror(errno.ENOTSUP))
			call(where, *args, **kwargs)
		def change(where, *args, **kwargs):
			path = os.path.realpath(f'/proc/self/fd/{where}' if isinstance(where, int) else where)
			on = next((disk for disk in disks if path == disk or path.startswith(disk + '/')), None)
			rel = os.path.relpath(path, pool if on is None else on)
			if on is not None:
				if fake_pool.is_read_only(path):
					raise OSError(refuse, os.strerror(refuse))
				give(where, path, *args, **kwargs)
			elif (path == pool or path.startswith(pool + '/')) and parts(rel):
				reached = [part for part in parts(rel) if takes(part)]
				if not reached:
					raise OSError(errno.EROFS, os.strerror(errno.EROFS))
				answers = []
				for part in reached if fake_pool.option_answer(pool, policy) in ('all', 'epall') else reached[-1:]:
					try:
						answers.append(give(part, part, *args, **kwargs))
					except OSError as e:
						answers.append(e)
				if answers[0] is not None:
					raise answers[0]
			else:
				return call(where, *args, **kwargs)
			show(name, rel)
		return change
	monkeypatch.setattr(os, 'mkdir', mkdir)
	for name in ('fchmod', 'chmod', 'utime', 'chown', 'setxattr'):
		monkeypatch.setattr(os, name, changing(name))
	return owners, clone


def two_disks_of_modes(job, fake_pool, **kwargs):
	'''two_disks(), V0's proj of mode 0750 and proj/sub of mode 0710, each with an attribute that names it.'''
	for rel, mode in (('proj', 0o750), ('proj/sub', 0o710)):
		folder = os.path.join(job.monitor, rel)
		os.makedirs(folder)
		os.setxattr(folder, 'user.of', rel.encode())
		os.chmod(folder, mode)
	return two_disks(job, fake_pool, **kwargs)


def assert_handed_over(job, pool, target, owners, rel='proj', left=()):
	'''
	Every folder restored at target from rel of V0 has the mode, time and attribute of V0's folder in the pool's view and on each disk that holds a part of it, and was
	given its owner there, but for the parts left: for each disk of the pool's list, the folders it holds, below target.
	'''
	[v0] = rv.list_versions(job.job_vault)
	found = []
	for disk in map(os.path.realpath, pool.fake.pools[pool.pool]):
		held = []
		for at, _, _ in os.walk(target):
			below = os.path.relpath(at, target)
			part = os.path.normpath(os.path.join(disk, os.path.relpath(at, pool.pool)))
			source = os.path.normpath(os.path.join(v0.path, rel, below))
			want = os.lstat(source)
			mode, mtime, owner = stat.S_IMODE(want.st_mode), want.st_mtime_ns, (want.st_uid, want.st_gid)
			# a whole job's own folder gets what the monitored root had: its record, which a run as root reads (trusted.*), else what V0's folder shows
			record = rv.version_root_record(source, print) if source == os.path.normpath(v0.path) else None
			if record is not None:
				mode, mtime, owner = record.mode, record.mtime_ns, (record.uid, record.gid)
			for place in (at, part):
				if place in left or (place == part and not os.path.isdir(part)):
					continue
				st = os.lstat(place)
				assert (stat.S_IMODE(st.st_mode), st.st_mtime_ns) == (mode, mtime), (place, oct(st.st_mode))
				if 'user.of' in os.listxattr(source):
					assert os.getxattr(place, 'user.of') == os.getxattr(source, 'user.of'), place
				if place == part:
					assert owners[part] == owner, part
					held.append(below)
		found.append(sorted(held))
	return found


def takes_no_change_text(part, target, error, pool, branch, marker=False, accept=False):
	'''
	The line an unfinished restore at target, picked up or accepted, is refused with where part, a part of its folder on branch of pool, takes no change: error,
	the disk's own. With marker, part holds the restore's marker, which the disk taken out of the pool's list would take with it. With accept (an --accept run),
	the way out says what --accept then keeps the folder without.
	'''
	way = ', or restore into another folder' if marker else (f'; {rv.taken_out_way_out(target, pool, [branch])}'
		+ (' (--accept keeps the folder without what that disk holds)' if accept else ''))
	return (f"{part}, part of the unfinished restore at {target}, is on a disk that takes no change now ({os.strerror(error)}), so what it holds could be neither "
		f'replaced nor given its mode and owner. This run restored nothing; once that disk can be written again, run the restore again{way}\n')


# each form of a restore that hands a folder over: the form of FORMS it is
HANDED_OVER = {'a_destination': 'a_destination', 'the_whole_job': 'the_whole_job', 'over_a_folder': 'a_folder', 'over_a_file': 'a_folder', 'over_a_link': 'a_folder',
	'in_place_where_nothing_stands': 'a_folder', 'picked_up': 'picked_up', 'accepted': 'accept'}


@pytest.mark.parametrize('function', ['func.setxattr', 'func.chmod', 'func.utimens', 'func.chown'])
@pytest.mark.parametrize('form', HANDED_OVER)
@pytest.mark.usefixtures('root_records')
def test_a_restored_folder_is_handed_over_on_each_disk_of_its_pool_whatever_the_policies(form, function, job, tmp_path, capsys, fake_pool, monkeypatch):
	# FAILS: refused in each. One of the four calls that hand a folder over acts on one disk alone (epmfs): exit 0 with no word, no policy read (but rename's, for
	# a folder moved aside), and the pool, and each disk's part of each folder, show what the version gives it
	pool, a, b = two_disks_of_modes(job, fake_pool)
	elsewhere = str(tmp_path / 'elsewhere')
	write_tree(elsewhere, {'a.txt': 'off the pool'})
	if form in ('over_a_file', 'over_a_link', 'in_place_where_nothing_stands'):
		for disk in (a, b):
			shutil.rmtree(os.path.join(disk, 'proj'))
		if form == 'over_a_file':
			write_tree(a, {'proj': 'f-now'})
		elif form == 'over_a_link':
			os.symlink(elsewhere, os.path.join(a, 'proj'))
	argv, target = form_on(job, pool, (a, b), HANDED_OVER[form])
	fake_pool.set_option(job.monitor, function, 'epmfs')
	if form in ('picked_up', 'accepted'):
		# the marker is on a, and the first run made the folder on b too
		os.makedirs(os.path.join(b, 'out', 'proj'), 0o700)
	beside = [os.path.join(disk, 'out') for disk in (a, b)] if HANDED_OVER[form] == 'a_folder' else []
	untouched = stamps(*beside, elsewhere)
	owners, _ = union_of_folders(monkeypatch, fake_pool, job.monitor)
	code, out, err = restoring(job, tmp_path, capsys, *argv, patch=(monkeypatch, job.monitor, [a, b]))
	assert code == 0, (code, out, err)
	assert err == '' if form != 'the_whole_job' else err.startswith(f'Restoring the whole job into {target} from V') and err.count('\n') == 1, err
	assert [option for _, option in fake_pool.option_reads] == (['func.rename'] * 2 if form == 'over_a_folder' else [])
	assert_restored(HANDED_OVER[form], target)
	folders = {'the_whole_job': ['.', 'proj', 'proj/sub'], 'accepted': ['.']}.get(form, ['.', 'sub'])
	assert assert_handed_over(job, pool, target, owners, '' if form == 'the_whole_job' else 'proj') == [folders, folders]
	assert stamps(*beside, elsewhere) == untouched
	if form == 'over_a_link':
		# the link was moved aside as a link, what it leads to untouched
		[aside] = moved_aside(target)
		assert os.readlink(aside) == elsewhere


@pytest.mark.parametrize('pool_of', ['two_disks_the_folder_on_one', 'one_disk'])
def test_a_folder_whole_on_one_disk_is_handed_over_there_whatever_the_policies(pool_of, job, tmp_path, capsys, fake_pool, monkeypatch):
	# FAILS: refused, though a policy that acts on one disk reaches all of such a folder. Exit 0 with no word, its one part and the pool as the version has it
	pool, a, b = two_disks_of_modes(job, fake_pool)
	argv, target = form_on(job, pool, (a, b), 'a_destination')
	if pool_of == 'one_disk':
		fake_pool.leave(job.monitor, b)
	fake_pool.set_option(job.monitor, 'category.action', 'epmfs')
	owners, _ = union_of_folders(monkeypatch, fake_pool, job.monitor, lands=lambda rel: [a])
	code, out, err = restoring(job, tmp_path, capsys, *argv)
	assert (code, err) == (0, ''), (code, out, err)
	assert_restored('a_destination', target)
	assert assert_handed_over(job, pool, target, owners) == ([['.', 'sub']] if pool_of == 'one_disk' else [['.', 'sub'], []])


def test_a_tree_with_parts_on_some_disks_only_is_handed_over_where_it_is(job, tmp_path, capsys, fake_pool, monkeypatch):
	# FAILS: refused. V0's folders spread over three disks as a create policy of its own would, the pool's calls acting on one disk: each part gets what the
	# version gives its folder, and none is made on a disk that held none
	places = {'proj': 'ab', 'proj/on_a': 'a', 'proj/on_b': 'b', 'proj/on_c': 'c', 'proj/on_c/deep': 'ac', 'proj/on_c/deep/er': 'b'}
	seed_monitor(job, {f'{rel}/f.txt': rel for rel in places})
	for rel, mode in zip(sorted(places, reverse=True), (0o750, 0o710, 0o701, 0o755, 0o500, 0o711)):
		os.setxattr(os.path.join(job.monitor, rel), 'user.of', rel.encode())
		os.chmod(os.path.join(job.monitor, rel), mode)
	run_backup(job)
	write_rule(job)
	for at, _, _ in os.walk(job.monitor):
		os.chmod(at, 0o755)
	pool = ShownPool(fake_pool, job.monitor, ['a', 'b', 'c'])
	disks = dict(zip('cab', pool.disks))	# c listed first, so that the disk a one-disk policy picks is not the one with the late part
	pool.hold(disks['a'], {'out/': None})
	fake_pool.set_option(job.monitor, 'category.action', 'epmfs')
	owners, _ = union_of_folders(monkeypatch, fake_pool, job.monitor, lands=lambda rel: [disks[name] for name in places[rel[len('out/'):]]])
	made, hand_over_folders = [], rv.hand_over_folders
	def holds():
		return [sorted(os.path.relpath(at, disk) for at, _, _ in os.walk(disk)) for disk in pool.disks]
	def handing(*args, **kwargs):
		made.extend(holds())
		return hand_over_folders(*args, **kwargs)
	monkeypatch.setattr(rv, 'hand_over_folders', handing)
	target = os.path.join(pool.pool, 'out', 'proj')
	code, out, err = restoring(job, tmp_path, capsys, os.path.join(job.monitor, 'proj'), os.path.join(job.monitor, 'out'), '--version', '0')
	assert (code, err) == (0, ''), (code, out, err)
	assert holds() == made
	assert assert_handed_over(job, pool, target, owners) == [['.', 'on_c', 'on_c/deep'], ['.', 'on_a', 'on_c', 'on_c/deep'], ['.', 'on_b', 'on_c', 'on_c/deep', 'on_c/deep/er']]


# the mode a restored folder ends with on disk a and on disk b of its pool, by what is restored, the access list on the version's folder and the disk that takes no lists: where every part was given its own, where a's was
# not reached (that disk joined the pool meanwhile, or this user may not open its place), where b's was not, and where neither was, so the pool's own calls are all there is. The list gives the group r-x under a mask of rwx, so a part that has it shows 770, one whose disk does not
# take it gets 750, and one that was not reached, where another was, and whose disk does not take it either stays as the restore made it, 700. The top folder of a whole job whose version keeps no record is closed, and gets no list.
# A folder with the sticky bit (1770) and the list: where some part was reached, one that was not stays closed, whatever its disk takes
MODES_ON_THE_DISKS = {
	('a_folder', 'no_list', 'both_take_lists'): ('755 755', '755 755', '755 755', '755 755'),
	('a_folder', 'no_list', 'a_takes_none'): ('755 755', '755 755', '755 755', '755 755'),
	('a_folder', 'no_list', 'b_takes_none'): ('755 755', '755 755', '755 755', '755 755'),
	('a_folder', 'a_list', 'both_take_lists'): ('770 770', '770 770', '770 770', '770 770'),
	('a_folder', 'a_list', 'a_takes_none'): ('750 770', '700 770', '750 770', '750 770'),
	('a_folder', 'a_list', 'b_takes_none'): ('770 750', '770 750', '770 700', '770 750'),
	('a_sticky_folder', 'a_list', 'both_take_lists'): ('1770 1770', '700 1770', '1770 700', '1770 1770'),
	('a_sticky_folder', 'a_list', 'a_takes_none'): ('1750 1770', '700 1770', '1750 700', '1750 1770'),
	('a_sticky_folder', 'a_list', 'b_takes_none'): ('1770 1750', '700 1750', '1770 700', '1770 1750'),
	('the_whole_job', 'no_list', 'both_take_lists'): ('700 700', '700 700', '700 700', '700 700'),
	('the_whole_job', 'no_list', 'a_takes_none'): ('700 700', '700 700', '700 700', '700 700'),
	('the_whole_job', 'no_list', 'b_takes_none'): ('700 700', '700 700', '700 700', '700 700'),
	('the_whole_job', 'a_list', 'both_take_lists'): ('700 700', '700 700', '700 700', '700 700'),
	('the_whole_job', 'a_list', 'a_takes_none'): ('700 700', '700 700', '700 700', '700 700'),
	('the_whole_job', 'a_list', 'b_takes_none'): ('700 700', '700 700', '700 700', '700 700'),
}
REACHED = ('every_part_reached', 'a_not_reached', 'b_not_reached', 'no_part_reached')


def restored_modes(job, target, pool, disks):
	'''The mode of the folder restored at target on each of disks, as MODES_ON_THE_DISKS has them; the pool shows it as the first one.'''
	found = modes(target, *(os.path.normpath(os.path.join(disk, os.path.relpath(target, pool.pool))) for disk in disks))
	assert found[0] == found[1], found
	return ' '.join(f'{mode:o}' for mode in found[1:])


@pytest.mark.parametrize('reached', REACHED)
@pytest.mark.parametrize('what, listed, takes_none', MODES_ON_THE_DISKS, ids=['-'.join(state) for state in MODES_ON_THE_DISKS])
def test_a_restored_folder_has_its_own_mode_on_each_disk_of_its_pool(what, listed, takes_none, reached, job, tmp_path, capsys, fake_pool, monkeypatch):
	# FAILS: [a_folder-a_list-b_takes_none] b has 770, the list's mask, as the pool's own call after the parts' goes to every disk; [the_whole_job-a_list] each disk that takes lists has the version folder's;
	# [a_folder-a_list-a_takes_none-no_part_reached] both have 750, the list's mask cut on b, and [b_takes_none] both 770, as the pool's call narrows for what its first disk answers;
	# [a_sticky_folder-*_not_reached] the part not reached, where its disk takes lists, has the list and 770, without the sticky bit
	pool, a, b = two_disks_of_modes(job, fake_pool)
	disks, none = {'a': a, 'b': b}, None if takes_none == 'both_take_lists' else takes_none[0]
	[v0] = rv.list_versions(job.job_vault)
	held = v0.path if what == 'the_whole_job' else os.path.join(v0.path, 'proj')
	with contextlib.suppress(OSError):
		# root's backup keeps a record of the monitored folder on the version folder
		os.removexattr(v0.path, rv.ROOT_META_XATTR)
	os.chmod(held, 0o755)
	if listed == 'a_list':
		try:
			os.setxattr(held, rv.ACCESS_LIST, access_list(7, 5, 5, 5, 5) if what == 'the_whole_job' else access_list(7, 7, 5, 7, 0))
		except OSError:
			pytest.skip('no access lists here')
	if what == 'a_sticky_folder':
		os.chmod(held, 0o1770)
	argv, target = form_on(job, pool, (a, b), what if what == 'the_whole_job' else 'a_destination')
	union_of_folders(monkeypatch, fake_pool, job.monitor, no_lists=disks.get(none))
	if reached != 'every_part_reached':
		hand_over_folders = rv.hand_over_folders
		def handing(folders, report, check_stop=None, parts=()):
			if reached == 'no_part_reached':
				# the parts are named all the same, at places where nothing is
				assert parts
				return hand_over_folders(folders, report, check_stop, [os.path.join(part, 'gone') for part in parts])
			left = os.path.realpath(disks[reached[0]])
			return hand_over_folders(folders, report, check_stop, [part for part in parts if not (os.path.realpath(part) + '/').startswith(left + '/')])
		monkeypatch.setattr(rv, 'hand_over_folders', handing)
	code, out, err = restoring(job, tmp_path, capsys, *argv)
	assert code == 0, (code, out, err)
	assert restored_modes(job, target, pool, (a, b)) == MODES_ON_THE_DISKS[what, listed, takes_none][REACHED.index(reached)]
	# told where a disk was asked for the folder's own list and did not take it; with no part reached the pool alone is asked, and it answers as its first listed disk did
	given = what != 'the_whole_job' and listed == 'a_list'
	told = given and (none == 'a' if reached == 'no_part_reached' else none not in (None, reached[0]))
	assert ('restored without all of its metadata: ' in err, 'closed to other users (mode 0700)' in err) == (told, what == 'the_whole_job'), err
	for name, disk in disks.items():
		part = os.path.normpath(os.path.join(disk, os.path.relpath(target, pool.pool)))
		closed = what == 'a_sticky_folder' and reached == f'{name}_not_reached'
		assert (rv.ACCESS_LIST in os.listxattr(part)) == (given and name != none and not closed), name


@pytest.mark.parametrize('takes_none, given', [('a', '750 770'), ('b', '770 750')], ids=['a_takes_none', 'b_takes_none'])
@pytest.mark.parametrize('what', ['a_whole_job_by_its_record', 'a_setgid_folder'])
def test_a_list_that_a_record_holds_and_a_setgid_bit_go_to_each_disk_of_the_pool(what, takes_none, given, job, tmp_path, capsys, fake_pool, monkeypatch, root_records):
	# FAILS [b_takes_none]: b has the list's mask, 770 and 2770
	value = access_list(7, 7, 5, 7, 0)
	try:
		os.setxattr(job.monitor, rv.ACCESS_LIST, value)
	except OSError:
		pytest.skip('no access lists here')
	pool, a, b = two_disks_of_modes(job, fake_pool)
	os.removexattr(job.monitor, rv.ACCESS_LIST)
	os.chmod(job.monitor, 0o755)
	[v0] = rv.list_versions(job.job_vault)
	os.setxattr(os.path.join(v0.path, 'proj'), rv.ACCESS_LIST, value)
	os.chmod(os.path.join(v0.path, 'proj'), 0o2770)
	argv, target = form_on(job, pool, (a, b), 'a_destination' if what == 'a_setgid_folder' else 'the_whole_job')
	union_of_folders(monkeypatch, fake_pool, job.monitor, no_lists={'a': a, 'b': b}[takes_none])
	code, out, err = restoring(job, tmp_path, capsys, *argv)
	assert code == 0 and 'restored without all of its metadata: ' in err, (code, out, err)
	assert restored_modes(job, target, pool, (a, b)) == (' '.join(f'2{mode}' for mode in given.split()) if what == 'a_setgid_folder' else given)


@pytest.mark.parametrize('setgid', [False, True], ids=['plain', 'setgid_folder'])
@pytest.mark.parametrize('refuse', [errno.EROFS, errno.EIO], ids=['read_only', 'failed'])
@pytest.mark.parametrize('form', ['picked_up', 'accept'])
def test_an_unfinished_restore_with_part_of_its_folder_on_a_disk_that_takes_no_change_is_refused_until_it_does(form, refuse, setgid, job, tmp_path, capsys,
		fake_pool, monkeypatch):
	# FAILS: refused in the wait's words. The unfinished restore's folder, its marker in it, is on disk a and a part of it with a file on disk b, which takes no change
	# now, remounted read-only or failing: b's part would keep the restore's 0700 and owner, and an old copy there would stay. Refused by that disk's own
	# error, nothing copied, the marker kept; b takes changes again, the same restore exits 0 with b's part handed over too. [setgid_folder] b's part has the
	# setgid bit of the folder it was made in, as mergerfs's clone of a folder leaves it: the restore's own all the same
	pool, a, b = two_disks_of_modes(job, fake_pool)
	argv, target = form_on(job, pool, (a, b), form)
	part = os.path.join(b, 'out', 'proj')
	if setgid:
		os.chmod(os.path.dirname(part), 0o2755)
	os.mkdir(part, 0o700)
	assert stat.S_IMODE(os.lstat(part).st_mode) == (0o2700 if setgid else 0o700)
	write_tree(part, {'old.txt': 'put here by the earlier run'})
	fake_pool.set_read_only(b)
	with monkeypatch.context() as patched:
		union_of_folders(patched, fake_pool, job.monitor, refuse=refuse)
		refused(job, tmp_path, capsys, takes_no_change_text(part, target, refuse, pool.pool, b, accept=form == 'accept'), (pool.pool, a, b), *argv)
	assert os.path.lexists(os.path.join(target, rv.RESTORE_MARKER_NAME))
	fake_pool.set_read_only(b, False)
	owners, _ = union_of_folders(monkeypatch, fake_pool, job.monitor)
	code, out, err = restoring(job, tmp_path, capsys, *argv)
	assert (code, err) == (0, ''), (code, out, err)
	assert_restored(form, target)
	assert assert_handed_over(job, pool, target, owners) == ([['.'], ['.']] if form == 'accept' else [['.', 'sub'], ['.', 'sub']])
	assert not os.path.lexists(os.path.join(target, rv.RESTORE_MARKER_NAME))


@pytest.mark.parametrize('form', ['picked_up', 'accept'])
def test_an_unfinished_restore_with_part_of_its_folder_on_a_disk_of_mode_ro_goes_on(form, job, tmp_path, capsys, fake_pool, monkeypatch):
	# FAILS: refused in the wait's words. Disk b holds part of the unfinished restore's folder and is RO in the pool's list, its mount writable: the pool's own
	# calls pass over it, the restore's own on its part do not: exit 0 with no word, b's part handed over. (With the marker on such a disk, [accept] would say so: it
	# cannot be unlinked through the pool, one warning, exit 0)
	pool, a, b = two_disks_of_modes(job, fake_pool)
	argv, target = form_on(job, pool, (a, b), form)
	os.mkdir(os.path.join(b, 'out', 'proj'), 0o700)
	fake_pool.set_mode(job.monitor, b, 'RO')
	owners, _ = union_of_folders(monkeypatch, fake_pool, job.monitor)
	code, out, err = restoring(job, tmp_path, capsys, *argv)
	assert (code, err) == (0, ''), (code, out, err)
	assert_restored(form, target)
	assert assert_handed_over(job, pool, target, owners) == ([['.'], ['.']] if form == 'accept' else [['.', 'sub'], ['.']])


@pytest.mark.parametrize('listed', ['first', 'last'])
@pytest.mark.parametrize('form', ['first_run', 'first_run_private_root', 'picked_up', 'accepted'])
@pytest.mark.usefixtures('root_records')
def test_a_whole_job_goes_on_beside_a_disk_kept_read_only_with_one_warning(form, listed, job, tmp_path, capsys, fake_pool, monkeypatch):
	# FAILS: [picked_up, accepted] refused in the wait's words, though a job's first run went on; [first_run, first_run_private_root] exit 0 with no word. A disk of
	# the pool kept read-only on purpose holds the monitored root alone, empty and 0755 (or 0700, with no unfinished restore there), as the restore did not
	# make it: exit 0, and one warning says that this root did not get the version's mode, owner and times, which the pool shows where that disk is listed first
	pool, a, b = two_disks_of_modes(job, fake_pool)
	argv, target = form_on(job, pool, (a, b), 'the_whole_job')
	kept, other = (a, b) if listed == 'first' else (b, a)
	fake_pool.set_read_only(kept)
	if form == 'first_run_private_root':
		os.chmod(kept, 0o700)
	elif form != 'first_run':
		[v0] = rv.list_versions(job.job_vault)
		os.chmod(other, 0o700)
		os.chmod(pool.pool, 0o755 if listed == 'first' else 0o700)
		rv.write_restore_marker(target, job.job_name, '', v0)
	owners, _ = union_of_folders(monkeypatch, fake_pool, job.monitor)
	code, out, err = restoring(job, tmp_path, capsys, *argv, *(['--accept'] if form == 'accepted' else []))
	assert code == 0, (code, out, err)
	assert [line for line in err.splitlines() if not line.startswith('Restoring the whole job into ')] == [
		f"WARNING .: restored without all of its metadata: [Errno {errno.EROFS}] Read-only file system: '{kept}'"], err
	folders = ['.'] if form == 'accepted' else ['.', 'proj', 'proj/sub']
	if form != 'accepted':
		assert_restored('the_whole_job', target)
	parts = assert_handed_over(job, pool, target, owners, '', left=(kept, target) if listed == 'first' else (kept,))
	assert parts == ([[], folders] if listed == 'first' else [folders, []])
	assert stat.S_IMODE(os.lstat(kept).st_mode) == (0o700 if form == 'first_run_private_root' else 0o755) and os.listdir(kept) == []
	assert not os.path.lexists(os.path.join(target, rv.RESTORE_MARKER_NAME))


def test_a_new_folder_goes_on_beside_a_read_only_disk(job, tmp_path, capsys, fake_pool, monkeypatch):
	# pin: exit 0 with no word, as before. Disk b is read-only and holds no part of the folder, as a create policy picks no read-only disk
	pool, a, b = two_disks_of_modes(job, fake_pool)
	argv, target = form_on(job, pool, (a, b), 'a_destination')
	fake_pool.set_read_only(b)
	owners, _ = union_of_folders(monkeypatch, fake_pool, job.monitor)
	code, out, err = restoring(job, tmp_path, capsys, *argv)
	assert (code, err) == (0, ''), (code, out, err)
	assert_restored('a_destination', target)
	assert assert_handed_over(job, pool, target, owners) == [['.', 'sub'], []]


@pytest.mark.parametrize('refuse', [errno.EROFS, errno.EIO], ids=['read_only', 'failed'])
@pytest.mark.parametrize('listed', ['first', 'last'])
def test_a_disk_that_takes_no_change_from_the_copy_on_is_named_for_each_folder_it_holds(listed, refuse, job, tmp_path, request, capsys, fake_pool, monkeypatch):
	# FAILS: exit 0 and no word. A disk of the pool takes the folders and turns read-only, or fails, while the files are copied: each folder's warning names its part
	# there, once, and the other disk's parts are handed over. [read_only] a real kernel's handle answers the turn too (fstatvfs()), so the sync before the hand-over
	# fails the restore: b is on a filesystem of its own, so that each disk has its handle
	pool, a, b = two_disks_of_modes(job, fake_pool)
	if refuse == errno.EROFS:
		moved = os.path.join(request.getfixturevalue('other_filesystem'), 'b')
		shutil.move(b, moved)
		listed_disks = fake_pool.pools[pool.pool]
		listed_disks[listed_disks.index(b)] = b = moved
		fake_pool.add_mount(moved)
	argv, target = form_on(job, pool, (a, b), 'a_destination')
	owners, _ = union_of_folders(monkeypatch, fake_pool, job.monitor, refuse=refuse)
	broken = a if listed == 'first' else b
	if refuse == errno.EROFS:
		handles_read_only(monkeypatch, fake_pool, broken)
	finish_restore_copies = rv.finish_restore_copies
	monkeypatch.setattr(rv, 'finish_restore_copies', lambda *args: fake_pool.set_read_only(broken) or finish_restore_copies(*args))
	code, out, err = restoring(job, tmp_path, capsys, *argv)
	if refuse == errno.EROFS:
		assert code == rv.EXIT_COMMAND_FAILED and err.count(f'the disk {broken} has turned read-only since the restore began: what was restored may not be on it') == 1, (code, out, err)
		assert os.path.lexists(os.path.join(target, rv.RESTORE_MARKER_NAME)) and stat.S_IMODE(os.lstat(target).st_mode) == 0o700
		return
	parts = [os.path.join(broken, 'out', rel) for rel in ('proj/sub', 'proj')]
	assert (code, err.splitlines()) == (0, [f"WARNING {rel}: restored without all of its metadata: [Errno {refuse}] {os.strerror(refuse)}: '{part}'"
		for rel, part in zip(('proj/sub', 'proj'), parts)]), (code, out, err)
	assert_restored('a_destination', target)
	left = (*parts, target, os.path.join(target, 'sub')) if listed == 'first' else parts
	assert assert_handed_over(job, pool, target, owners, left=left) == ([[], ['.', 'sub']] if listed == 'first' else [['.', 'sub'], []])


@pytest.mark.skipif(os.geteuid() == 0, reason='root searches any folder')
def test_a_disk_whose_place_the_user_cannot_reach_is_left_to_the_pool(job, tmp_path, capsys, fake_pool, monkeypatch):
	# pin: exit 0. Another user's folder on disk b hides b's place of the restored folder from the restoring user: the pool's own calls
	# alone hand over what is there, and nothing says that the restore's own could not. The one line is of a copy b may hold already (warn_left_copies())
	pool, a, b = two_disks_of_modes(job, fake_pool)
	argv, target = form_on(job, pool, (a, b), 'a_destination')
	owners, _ = union_of_folders(monkeypatch, fake_pool, job.monitor, lands=lambda rel: [a])
	hidden = os.path.join(b, 'out')
	os.chmod(hidden, 0)
	try:
		code, out, err = restoring(job, tmp_path, capsys, *argv)
	finally:
		os.chmod(hidden, 0o700)
	assert (code, err) == (0, untold_line(pool.pool, target, f'{os.path.join(hidden, "proj")}: Permission denied')), (code, out, err)
	assert_restored('a_destination', target)
	assert assert_handed_over(job, pool, target, owners) == [['.', 'sub'], []]


@pytest.mark.parametrize('at', ['the_restored_folder', 'a_folder_in_it'])
def test_a_link_at_a_disks_place_of_a_folder_is_not_followed(at, job, tmp_path, capsys, fake_pool, monkeypatch):
	# A link stands on disk b, the second listed, where the restored folder (refused), or a folder in it (passed over), would be, planted there on the disk itself: what it leads to, and a folder in that
	# with the name of one restored, keep their mode, time and attributes; the part on disk a is handed over, exit 0 with no word. (The pool's own calls act
	# on a alone here, b being of mode RO by the hand-over: through b's link they would reach what it leads to, as V0 has a folder of that name there)
	pool, a, b = two_disks_of_modes(job, fake_pool)
	argv, target = form_on(job, pool, (a, b), 'a_destination')
	fake_pool.set_option(job.monitor, 'category.action', 'epmfs')
	elsewhere = tmp_path / 'elsewhere'
	(elsewhere / 'sub').mkdir(parents=True)
	before = stamps(str(elsewhere))
	in_it = at == 'a_folder_in_it'
	union_of_folders(monkeypatch, fake_pool, job.monitor, lands=lambda rel: [a, b] if in_it and rel == 'out/proj' else [a])
	link = os.path.join(b, 'out', 'proj', *(['sub'] if in_it else []))
	hand_over_folders = rv.hand_over_folders
	if in_it:
		monkeypatch.setattr(rv, 'hand_over_folders', lambda *args: fake_pool.set_mode(job.monitor, b, 'RO') or os.symlink(elsewhere, link) or hand_over_folders(*args))
	else:
		os.symlink(elsewhere, link)
	code, out, err = restoring(job, tmp_path, capsys, *argv)
	if not in_it:
		# the restored folder's own place: refused before anything is copied, as mergerfs takes the name there as its folder and writes through it
		assert code == rv.EXIT_COMMAND_FAILED and err.startswith(f'{link}, what {target} is on a disk of its pool, is a symlink, not a folder: not restoring into it.'), (code, out, err)
		assert os.path.islink(link) and stamps(str(elsewhere)) == before
		return
	assert (code, err) == (0, ''), (code, out, err)
	assert_restored('a_destination', target)
	assert os.path.islink(link) and stamps(str(elsewhere)) == before and os.listxattr(elsewhere) == os.listxattr(elsewhere / 'sub') == []
	assert [stat.S_IMODE(os.lstat(os.path.join(a, 'out', rel)).st_mode) for rel in ('proj', 'proj/sub')] == [0o750, 0o710]


@pytest.mark.parametrize('form', ['the_whole_job', 'picked_up', 'a_part_made_while_it_is_copied'])
@pytest.mark.usefixtures('root_records')
def test_the_folder_is_private_on_each_disk_while_it_is_copied(form, job, tmp_path, capsys, fake_pool, monkeypatch):
	# FAILS: refused, and on 0.56.2 a's root stays 0755. The pool's chmod acts on one disk.
	# [the_whole_job] The monitored root was there before the restore, 0755 on both disks: other users could look in there while the job is copied, or put
	# entries in where the root lets them write. [picked_up] So could they in a part of an unfinished restore's folder that is no longer private.
	# [a_part_made_while_it_is_copied] The folder is on disk b alone until a copy lands on a, where mergerfs makes it with the mode the pool shows, and is
	# handed over there with the rest, though a chmod through the pool picks b alone
	pool, a, b = two_disks_of_modes(job, fake_pool)
	argv, target = form_on(job, pool, (a, b), 'a_destination' if form == 'a_part_made_while_it_is_copied' else form)
	rel = os.path.relpath(target, pool.pool)
	places = [os.path.normpath(os.path.join(disk, rel)) for disk in (a, b)]
	fake_pool.set_option(job.monitor, 'func.chmod', 'epmfs')
	owners, clone = union_of_folders(monkeypatch, fake_pool, job.monitor, lands=None if form != 'a_part_made_while_it_is_copied' else lambda rel: [b])
	if form != 'a_part_made_while_it_is_copied':
		for place in places:
			os.makedirs(place, exist_ok=True)
			# every part open, a disk of an unfinished restore's marker that names none counting whatever its mode: the pool's chmod acts on b alone, so only the
			# claim's own closes a's
			os.chmod(place, 0o755)
	copying, copy = [], rv.cp_af_copy_path
	def copied(*args, **kwargs):
		if form == 'a_part_made_while_it_is_copied':
			clone(a, rel)
		copying.append([stat.S_IMODE(os.stat(place).st_mode) for place in places])
		return copy(*args, **kwargs)
	monkeypatch.setattr(rv, 'cp_af_copy_path', copied)
	code, out, err = restoring(job, tmp_path, capsys, *argv)
	assert code == 0 and copying and all(modes == [0o700, 0o700] for modes in copying), (code, out, err, copying)
	assert_restored('the_whole_job' if form == 'the_whole_job' else 'a_destination', target)
	folders = ['.', 'proj', 'proj/sub'] if form == 'the_whole_job' else ['.', 'sub']
	assert assert_handed_over(job, pool, target, owners, '' if form == 'the_whole_job' else 'proj') == [['.'] if form == 'a_part_made_while_it_is_copied' else folders, folders]


def owned_by_another(monkeypatch, job, pool, owners, uid=1234):
	'''The folders of V0 belong to uid, and one the pool shows belongs to whom its first listed disk's part was given (owners), as os.lstat tells both from now on.'''
	lstat = os.lstat
	def of(st, owner):
		fields, named = st.__reduce__()[1]
		return os.stat_result((*fields[:4], owner, owner, *fields[6:]), named)
	def looking(path, *args, **kwargs):
		st = lstat(path, *args, **kwargs)
		spelled = os.path.abspath(os.fsdecode(path))
		if not stat.S_ISDIR(st.st_mode):
			return st
		if spelled.startswith(job.job_vault + '/V'):
			return of(st, uid)
		if spelled.startswith(pool.pool + '/'):
			parts = [os.path.join(disk, os.path.relpath(spelled, pool.pool)) for disk in map(os.path.realpath, pool.fake.pools[pool.pool])]
			shown = next(filter(os.path.isdir, parts), None)
			return of(st, owners[shown][0]) if shown in owners else st
		if spelled in owners:
			# a disk's part itself
			return of(st, owners[spelled][0])
		return st
	monkeypatch.setattr(os, 'lstat', looking)


@pytest.mark.parametrize('given', [1, 2, 3], ids=['one_part', 'both_parts', 'the_pool_too'])
def test_accept_after_a_run_cut_among_a_folders_disks_hands_every_part_over(given, job, tmp_path, capsys, fake_pool, monkeypatch):
	# FAILS: refused. A run is killed among the calls that hand proj/sub over, once its owner was given on so many of its disks: --accept passes over a
	# folder that its owner has already, as the pool shows it, which is its part on the first listed disk; that part is handed over last of the disks', so a
	# folder it passes over has every part handed over
	class Killed(BaseException):
		pass
	pool, a, b = two_disks_of_modes(job, fake_pool)
	argv, target = form_on(job, pool, (a, b), 'a_destination')
	fake_pool.set_option(job.monitor, 'func.chown', 'epmfs')
	owners, _ = union_of_folders(monkeypatch, fake_pool, job.monitor)
	owned_by_another(monkeypatch, job, pool, owners)
	left, restore_folder_meta = [given], rv.restore_folder_meta
	def killed(*args, **kwargs):
		reason = restore_folder_meta(*args, **kwargs)
		left[0] -= 1
		if left[0] == 0:
			raise Killed
		return reason
	monkeypatch.setattr(rv, 'restore_folder_meta', killed)
	with pytest.raises(Killed):
		restoring(job, tmp_path, capsys, *argv)
	assert os.path.lexists(os.path.join(target, rv.RESTORE_MARKER_NAME))
	assert sorted(part for part in owners if os.path.basename(part) == 'sub') == sorted(os.path.join(disk, 'out', 'proj', 'sub') for disk in ((b,) if given == 1 else (a, b)))
	code, out, err = restoring(job, tmp_path, capsys, *argv, '--accept')
	assert (code, err) == (0, ''), (code, out, err)
	assert assert_handed_over(job, pool, target, owners) == [['.', 'sub'], ['.', 'sub']]


@pytest.mark.parametrize('target', ['/', '/mnt/pool/out/proj', os.fsdecode(b'/mnt/pool/out/caf\xe9')], ids=['the_root', 'a_folder', 'a_name_not_utf_8'])
def test_a_folder_is_handed_over_on_each_disk_from_the_last_listed_then_through_the_pool(target, monkeypatch):
	# FAILS: 34af180 hands a folder over through the pool alone. The cost and the order: for each folder one hand-over a disk of the pool's list, whether the disk holds a part or
	# not, the first listed last, and one through the pool; the folders inside first; off a pool one a folder. [the_root] A pool mounted at / (reasoned, no
	# such pool was run). [a_name_not_utf_8] The place on a disk is cut from the path by characters, whatever its bytes
	name = os.fsdecode(b'na\xefve')
	folders = [(f'/vault/{below}'.rstrip('/'), os.path.join(target, below) if below else target, below) for below in ('', name, f'{name}/deep')]
	given = []
	def handing(source, dest, **kwargs):
		given.append((source, dest, kwargs.get('top', False)))
		if dest.startswith('/disk1'):
			raise FileNotFoundError(errno.ENOENT, os.strerror(errno.ENOENT), dest)
	monkeypatch.setattr(rv, 'restore_folder_meta', handing)
	for parts in (['/disk2', '/disk1/media'], []):
		given.clear()
		report = rv.RestoreReport()
		report.target = target
		rv.hand_over_folders(folders, report, None, parts)
		assert given == [(source, place, below == '') for source, dest, below in reversed(folders) for place in (*(f'{part}/{below}'.rstrip('/') for part in parts), dest)]
		assert (report.handed_over, report.warned, report.failed) == (3, 0, 0)


def test_a_folders_one_warning_is_the_first_error_of_its_calls_and_names_the_part(monkeypatch, capsys):
	# FAILS: 34af180 hands a folder over through the pool alone. Every call on a folder fails: one warning, with the error of the first call, which is a disk's part, so it
	# names the disk; a folder with an error is not counted as handed over, and a disk that holds no part gives none
	def failing(source, dest, **kwargs):
		if dest == '/disk1/out':
			raise FileNotFoundError(errno.ENOENT, os.strerror(errno.ENOENT), dest)
		return f'[Errno 1] Operation not permitted: {dest!r}'
	monkeypatch.setattr(rv, 'restore_folder_meta', failing)
	report = rv.RestoreReport()
	report.target = '/pool/out'
	rv.hand_over_folders([('/vault/out', '/pool/out', 'out')], report, None, ['/disk3/out', '/disk2/out', '/disk1/out'])
	assert (report.handed_over, report.failed) == (0, 0)
	assert capsys.readouterr().err == "WARNING out: restored without all of its metadata: [Errno 1] Operation not permitted: '/disk3/out'\n"


def test_the_parts_of_a_restored_folder_are_the_pools_disks_from_the_last_listed(job, tmp_path, capsys, fake_pool, monkeypatch):
	# FAILS: no such function on 34af180. A whole job on a pool of three disks: the claim gives the hand-over each disk's place once, the last listed first, a pool's own
	# root as the disk's folder itself (its list spells it <disk>/., which would follow a link there); a file's restore claims none
	v0_of(job)
	pool = ShownPool(fake_pool, job.monitor, ['b', 'c', 'a'])
	pool.show()
	claimed, claim_parts = [], rv.claim_parts
	monkeypatch.setattr(rv, 'claim_parts', lambda *args: claimed.append(claim_parts(*args)) or claimed[-1])
	code, out, err = restoring(job, tmp_path, capsys, job.monitor, *IN_PLACE, '--yes')
	assert code == 0 and claimed == [pool.disks[::-1]], (code, out, err, claimed)
	assert restoring(job, tmp_path, capsys, os.path.join(job.monitor, 'keep.txt'), *IN_PLACE)[::2] == (0, '') and len(claimed) == 1


def test_a_folder_whose_name_is_not_utf_8_is_handed_over_on_each_disk(job, tmp_path, capsys, fake_pool, monkeypatch):
	# FAILS: refused. The restored folder's own name, and that of one in it, hold a byte that is not UTF-8
	named, inner = os.fsdecode(b'caf\xe9'), os.fsdecode(b'na\xefve')
	seed_monitor(job, {f'{named}/{inner}/f.txt': 'f'})
	os.chmod(os.path.join(job.monitor, named, inner), 0o710)
	run_backup(job)
	write_rule(job)
	pool = ShownPool(fake_pool, job.monitor, ['a', 'b'])
	a, b = pool.disks
	pool.hold(a, {'out/': None})
	fake_pool.set_option(job.monitor, 'func.chmod', 'epmfs')
	owners, _ = union_of_folders(monkeypatch, fake_pool, job.monitor)
	code, out, err = restoring(job, tmp_path, capsys, os.path.join(job.monitor, named), os.path.join(job.monitor, 'out'), '--version', '0')
	assert (code, err) == (0, ''), (code, out, err)
	assert assert_handed_over(job, pool, os.path.join(pool.pool, 'out', named), owners, named) == [['.', inner], ['.', inner]]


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
		'is restored, or in place of it; the restore stops where it is mounted back meanwhile, so leave it out until '
		'the restore is over\n')


def hung_line(disk, pool, target):
	'''The line of disk, out of the list of the pool mounted at pool, which does not answer.'''
	return (f'Warning: {disk}, which mergerfs pool {pool} lists no more, does not answer, so whether it holds a copy of {target} cannot be told; if that disk will not '
		'answer again, detach it (umount -l, with the mount point of that disk, never /)\n')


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
@pytest.mark.usefixtures('root_records')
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
		looks_fail(monkeypatch, b)
		why = f'{b}/out/proj: {os.strerror(errno.EIO)}'
	code, out, err = restoring(job, tmp_path, capsys, *argv)
	assert (code, err) == (0, untold_line(pool.pool, target, why)), (code, out, err)
	assert_restored('a_destination', target)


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


@pytest.mark.parametrize('case', ['question_2_refuses', 'the_version_cannot_restore_it'])
def test_a_restore_that_is_refused_says_nothing_of_it(case, job, tmp_path, capsys, fake_pool, monkeypatch):
	# pin: the refusal's own text alone, exit 1, as before, though disk b, out of the list as the record tells, holds a copy of the target: nothing is restored for
	# that copy to show beside. [question_2_refuses] under the restore lock: the pool's policy for a rename set to act on one disk while the version is picked.
	# [the_version_cannot_restore_it] V0's proj is a referenced backup's link to the live folder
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
			fake_pool.set_option(job.monitor, 'func.rename', 'epmfs')
			return choose(*args, **kwargs)
		monkeypatch.setattr(rv, 'choose_version', choosing)
		text = rename_policy_refusal(target, pool.pool, 'epmfs')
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
	# FAILS: exit 0 with no line. Two of three disks out, their folders with them: one line for each, by the name the pool lists it under
	pool, disks, branches = folders_of_disks(job, tmp_path, fake_pool, ['media'] * 3)
	pool.hold(branches[0], {'out/': None})
	listed = list(fake_pool.pools[pool.pool])
	assert listed == branches
	for disk in disks[1:]:
		pool.unmount(disk)
	argv, target = (os.path.join(job.monitor, 'proj'), os.path.join(job.monitor, 'out'), '--version', '0'), os.path.join(pool.pool, 'out', 'proj')
	code, out, err = restoring(job, tmp_path, capsys, *argv)
	assert (code, err) == (0, gone_line(listed[1], pool.pool, target) + gone_line(listed[2], pool.pool, target)), (code, out, err)
	assert_restored('a_destination', target)


@pytest.mark.parametrize('form', ['a_link', 'a_file', 'a_destination', 'the_whole_job'])
@pytest.mark.usefixtures('root_records')
def test_a_listed_disk_whose_look_fails_is_said(form, job, tmp_path, capsys, fake_pool, monkeypatch):
	# FAILS, each form: exit 0 with no line. A disk the pool lists answers EIO to every look, as a shut-down XFS that is still mounted does: mergerfs counts a path
	# as there only where its lstat answers, so a copy there is hidden from the restore, and shows again once the disk is mounted anew. Whether it holds one
	# cannot be told, which one line says, with the place and the error. That line refuses nothing, and the restore goes on (exit 0 here, where no sync fails:
	# a real disk that answers EIO to every look fails the restore's sync, exit 1). [a_link] A link restored over a link, b's own behind EIO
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


@pytest.mark.usefixtures('root_records')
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
	# the look for its copy, and the claim's own at each part of a first run in place, which goes on too
	assert failed == [b, b]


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


@pytest.mark.parametrize('disk', ['the_mount_itself', 'a_folder_on_it', 'a_folder_of_the_root_filesystem'])
def test_a_disk_out_of_the_list_that_does_not_answer_is_said_and_left_behind(disk, job, tmp_path, capsys, fake_pool, monkeypatch):
	# FAILS: the restore stood still, with nothing said, until the disk answered. A disk b c, out of the list, hangs as a dying disk does: the look at it is left
	# behind after the limit (30 s; here 3), the restore goes on, whole, and the line names no mount to detach (FAILS on 0.56.3, which printed umount -l of the mount
	# holding the place: a sound one's where a link on the way had led the look off the disk). The process left behind stands in /, holds
	# nothing of the restore's but the pipe it would answer on, neither its output, nor a lock, nor a file above the pipe's number, and is no child of it, so no zombie is kept
	v0_of(job)
	disks = tmp_path / 'disks'
	if disk == 'the_mount_itself':
		pool = ShownPool(fake_pool, job.monitor, ['a', 'b c'])
	elif disk == 'a_folder_on_it':
		for mounted in ('a', 'b c'):
			fake_pool.add_mount(str(disks / mounted))
		pool = ShownPool(fake_pool, job.monitor, ['a', str(disks / 'b c' / 'media')], fstype=None)
	else:
		fake_pool.add_mount(str(disks / 'a'))
		pool = ShownPool(fake_pool, job.monitor, ['a', str(tmp_path / 'srv' / 'b c')], fstype=None)
	a, b = pool.disks
	pool.hold(a, {'out/': None})
	pool.hold(b, {'out/proj/old.txt': 'old'})
	argv, target = form_on(job, pool, (a, b), 'a_destination')
	taken_out(tmp_path, fake_pool, pool, b)
	monkeypatch.setattr(rv, 'RESTORE_LEFT_DISK_SECONDS', 3)
	me, looking, real = os.getpid(), tmp_path / 'looking', os.lstat
	def lstat(path, *args, **kwargs):
		if (os.fsdecode(path) + '/').startswith(b + '/'):
			if os.getpid() != me:
				looking.write_text(str(os.getpid()))
			time.sleep(60)
		return real(path, *args, **kwargs)
	monkeypatch.setattr(os, 'lstat', lstat)
	# the folder the restore is typed in, and a file of its caller's open above the number the pipe gets
	monkeypatch.chdir(tmp_path)
	with open(tmp_path / 'above', 'w', encoding='ascii') as file:
		above = fcntl.fcntl(file.fileno(), fcntl.F_DUPFD, 500)
	started = time.monotonic()
	code, out, err = restoring(job, tmp_path, capsys, *argv)
	os.close(above)
	took = time.monotonic() - started
	left = int(looking.read_text())
	try:
		assert (code, err) == (0, hung_line(b, pool.pool, target)) and 3 <= took < 30, (code, took, out, err)
		assert_restored('a_destination', target)
		assert [os.readlink(f'/proc/{left}/fd/{fd}').split(':')[0] for fd in os.listdir(f'/proc/{left}/fd')] == ['pipe']
		assert os.readlink(f'/proc/{left}/cwd') == '/'
		with pytest.raises(ChildProcessError):
			os.waitpid(left, os.WNOHANG)
	finally:
		os.kill(left, signal.SIGKILL)


@pytest.mark.parametrize('how', ['fails', 'ends_with_no_answer'])
def test_a_disk_out_of_the_list_whose_look_gives_no_answer_is_said_with_why(how, job, tmp_path, capsys, fake_pool, monkeypatch):
	# pin [fails]: the line with the look's own error, as before the look ran apart; [ends_with_no_answer] the process that looks is gone with nothing said
	pool, a, b = two_disks(job, fake_pool)
	argv, target = form_on(job, pool, (a, b), 'a_destination')
	write_tree(b, {'out/proj/old.txt': 'old'})
	taken_out(tmp_path, fake_pool, pool, b)
	if how == 'fails':
		looks_fail(monkeypatch, b)
		why = os.strerror(errno.EIO)
	else:
		me, real = os.getpid(), os.lstat
		def lstat(path, *args, **kwargs):
			if (os.fsdecode(path) + '/').startswith(b + '/'):
				assert os.getpid() != me
				os._exit(3)
			return real(path, *args, **kwargs)
		monkeypatch.setattr(os, 'lstat', lstat)
		why = 'the process that looked at it ended with no answer'
	code, out, err = restoring(job, tmp_path, capsys, *argv)
	assert (code, err) == (0, untold_line(pool.pool, target, f'{b}/out/proj: {why}')), (code, out, err)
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


@pytest.mark.parametrize('form', ['picked_up', 'accept'])
def test_an_unfinished_restore_with_an_empty_part_on_a_disk_that_takes_no_change_goes_on(form, job, tmp_path, capsys, fake_pool, monkeypatch):
	# FAILS: refused, though the empty part holds nothing that could be neither replaced nor handed over, as for a disk that turns read-only on the way
	pool, a, b = two_disks_of_modes(job, fake_pool)
	argv, target = form_on(job, pool, (a, b), form)
	os.mkdir(os.path.join(b, 'out', 'proj'), 0o700)
	fake_pool.set_read_only(b)
	union_of_folders(monkeypatch, fake_pool, job.monitor)
	code, out, err = restoring(job, tmp_path, capsys, *argv)
	assert code == 0 and err.count('WARNING') == 1, (code, out, err)


def test_a_target_that_takes_no_change_is_said_and_left(job, tmp_path, capsys, fake_pool, monkeypatch):
	# FAILS: a traceback (the claim's own fchmod through the pool, EROFS)
	pool, a, b = two_disks_of_modes(job, fake_pool)
	argv, target = form_on(job, pool, (a, b), 'accept')
	def fchmod(fd, mode):
		raise OSError(errno.EROFS, os.strerror(errno.EROFS))
	with monkeypatch.context() as patched:
		patched.setattr(os, 'fchmod', fchmod)
		code, out, err = restoring(job, tmp_path, capsys, *argv)
	assert (code, err) == (rv.EXIT_COMMAND_FAILED, takes_no_change_text(os.path.join(a, 'out', 'proj'), target, errno.EROFS, pool.pool, a, marker=True)), (code, out, err)
	code, out, err = restoring(job, tmp_path, capsys, *argv)
	assert (code, err) == (0, ''), (code, out, err)


@pytest.mark.parametrize('at', ['a_link', 'a_file'])
def test_anything_but_a_folder_at_a_disks_place_of_the_target_is_refused(at, job, tmp_path, capsys, fake_pool, monkeypatch):
	# FAILS: restored, mergerfs taking the name on that disk as its folder
	pool, a, b = two_disks_of_modes(job, fake_pool)
	argv, target = form_on(job, pool, (a, b), 'picked_up')
	place = os.path.join(b, 'out', 'proj')
	if at == 'a_link':
		os.symlink(tmp_path, place)
	else:
		write_tree(os.path.dirname(place), {'proj': 'a file'})
	code, out, err = restoring(job, tmp_path, capsys, *argv)
	said = 'is a symlink, not a folder' if at == 'a_link' else 'is not a folder'
	assert code == rv.EXIT_COMMAND_FAILED and err.startswith(f'{place}, what {target} is on a disk of its pool, {said}: not restoring into it.'), (code, out, err)
	assert 'move it away there and run the restore again' in err, err
	assert os.path.lexists(os.path.join(target, rv.RESTORE_MARKER_NAME))


@pytest.mark.parametrize('how', ['1777_in_the_pools_view', 'open_on_the_second_disk', 'anothers_on_the_second_disk', 'sticky_above_a_missing_folder', 'a_link_on_the_way'])
def test_a_folder_above_the_target_is_asked_on_each_disk(how, job, tmp_path, capsys, fake_pool, monkeypatch):
	# FAILS: restored in each, as the pool's path alone was asked, and a sticky folder passed
	pool, a, b = two_disks_of_modes(job, fake_pool)
	argv, target = form_on(job, pool, (a, b), 'a_destination')
	out_b = os.path.join(b, 'out')
	if how == '1777_in_the_pools_view':
		os.chmod(os.path.join(pool.pool, 'out'), 0o1777)
		os.chmod(os.path.join(a, 'out'), 0o1777)
		named = os.path.join(a, 'out')
	elif how == 'open_on_the_second_disk':
		os.makedirs(out_b, exist_ok=True)
		os.chmod(out_b, 0o777)
		named = out_b
	elif how == 'anothers_on_the_second_disk':
		os.makedirs(out_b, exist_ok=True)
		named = out_b
		lstat, others = os.lstat, os.path.realpath(out_b)
		def looking(path, *args, **kwargs):
			st = lstat(path, *args, **kwargs)
			if os.fsdecode(path) != others:
				return st
			fields, rest = st.__reduce__()[1]
			return os.stat_result((*fields[:4], 1234, 1234, *fields[6:]), rest)
		monkeypatch.setattr(os, 'lstat', looking)
	elif how == 'sticky_above_a_missing_folder':
		shutil.rmtree(out_b, ignore_errors=True)
		os.chmod(b, 0o1777)
		named = b
	else:
		shutil.rmtree(out_b, ignore_errors=True)
		os.symlink(tmp_path, out_b)
		named = out_b
	code, out, err = restoring(job, tmp_path, capsys, *argv)
	assert code == rv.EXIT_COMMAND_FAILED or code == 2, (code, out, err)
	named = os.path.join(os.path.realpath(os.path.dirname(named)), os.path.basename(named))
	assert (f'{named} is a symlink, not a folder;' if how == 'a_link_on_the_way' else f'another user can change {named};') in err, (code, out, err)
	# a link on a disk is no matter of who can write: the way out is the listed name, the link itself, or a folder off the pool
	if how == 'a_link_on_the_way':
		assert 'list the disk by its real path, or mount the pool again' in err and 'off the pool' in err and 'only you (or root)' not in err, err
	assert not os.path.lexists(target)


@pytest.mark.parametrize('form,wrong,followed', [('a_destination', 'open', 'on_the_disk'), ('a_destination', 'open', 'off_the_pool'), ('a_destination', 'anothers', 'on_the_disk'),
	('a_destination', 'a_file', 'off_the_pool'), ('a_destination', 'a_file', 'on_the_pool'), ('a_folder', 'open', 'on_the_disk'), ('a_folder', 'open', 'off_the_pool'), ('a_folder', 'anothers', 'on_the_disk')])
def test_the_way_out_of_a_folder_a_disk_alone_holds_leads_out(form, wrong, followed, job, tmp_path, capsys, fake_pool, monkeypatch):
	# FAILS: told "pick a destination only you (or root) can write to" (in place: "restore into a folder only you (or root) can write to instead"), where another
	# destination on the pool can meet the same folder of disk b, however private. FAILS on 0.56.3 too, which told to leave the pool, though another folder on it can
	# do (on_the_pool). [a_folder: in place] b's own folder, where the pool holds the folder restored
	pool, a, b = two_disks_of_modes(job, fake_pool)
	argv, target = form_on(job, pool, (a, b), form)
	in_place = form == 'a_folder'
	folder = b if in_place else os.path.join(b, 'out')
	chowned = []
	if wrong == 'open':
		os.chmod(folder, 0o777)
	elif wrong == 'a_file':
		shutil.rmtree(folder)
		write_tree(b, {'out': 'a file'})
	else:
		# the test's user can give a folder to no other: the owner is stood in until the "chown"
		lstat = os.lstat
		def looking(path, *args, **kwargs):
			st = lstat(path, *args, **kwargs)
			if chowned or os.fsdecode(path) != folder:
				return st
			fields, named = st.__reduce__()[1]
			return os.stat_result((*fields[:4], 1234, 1234, *fields[6:]), named)
		monkeypatch.setattr(os, 'lstat', looking)
	way = f'{"restore into another folder instead" if in_place else "pick another destination"}, off the pool if each one there meets the same folder'
	if wrong == 'a_file':
		said = f'{folder} is a file, not a folder'
	else:
		said, way = f'another user can change {folder}', f'give that folder to root or to yourself (chown) and run chmod go-w on it, or {way}'
	head = 'Not restoring in place' if in_place else f'Not restoring into {os.path.join(pool.pool, "out")}'
	code, out, err = restoring(job, tmp_path, capsys, *argv)
	assert (code, out, err) == (rv.EXIT_USAGE, '', f'{head}: {said}; {way}\n')
	assert moved_aside(target) == [] if in_place else not os.path.lexists(target)
	if followed == 'on_the_disk':
		chowned.append(True)
		os.chmod(folder, stat.S_IMODE(os.lstat(folder).st_mode) & ~0o022)
		code, out, err = restoring(job, tmp_path, capsys, *argv, patch=(monkeypatch, job.monitor, [a, b]) if in_place else None)
		assert (code, err) == (0, ''), (code, out, err)
		assert_restored(form, target)
	else:
		elsewhere = tmp_path / ('elsewhere' if followed == 'off_the_pool' else os.path.join(pool.pool, 'elsewhere'))
		elsewhere.mkdir()
		code, out, err = restoring(job, tmp_path, capsys, os.path.join(job.monitor, 'proj'), str(elsewhere), '--version', '0')
		assert (code, err) == (0, ''), (code, out, err)
		assert tree(str(elsewhere / 'proj')) == PROJ_V0


@pytest.mark.parametrize('mode', [0o775, 0o777, 0o1777])
def test_a_whole_job_is_not_copied_where_others_can_still_write_after_the_claim(mode, job, tmp_path, capsys, fake_pool, monkeypatch):
	# FAILS: restored, the pool showing the open mode for the whole copy
	pool, a, b = two_disks_of_modes(job, fake_pool)
	argv, target = form_on(job, pool, (a, b), 'the_whole_job')
	os.chmod(pool.pool, mode)
	fchmod = os.fchmod
	# the pool shows the read-only disk's own mode, whatever it is told
	monkeypatch.setattr(os, 'fchmod', lambda fd, new: None if os.path.realpath(f'/proc/self/fd/{fd}') == pool.pool else fchmod(fd, new))
	code, out, err = restoring(job, tmp_path, capsys, *argv)
	assert code == rv.EXIT_COMMAND_FAILED and f'Not restoring into {target}: other users can write to {target},' in err, (code, out, err)
	# FAILS: chmod alone, which takes nothing on NTFS or exFAT mounted umask=000
	assert 'mount the disk with another umask, or fmask and dmask, option' in err, err
	assert os.listdir(target) == []


def test_a_name_put_in_the_monitored_root_before_the_claim_is_refused(job, tmp_path, capsys, fake_pool, monkeypatch):
	# FAILS: restored over what was put there
	pool, a, b = two_disks_of_modes(job, fake_pool)
	argv, target = form_on(job, pool, (a, b), 'the_whole_job')
	claim = rv.claim_restore_target
	monkeypatch.setattr(rv, 'claim_restore_target', lambda at, *args: os.mkdir(os.path.join(at, 'planted')) or claim(at, *args))
	code, out, err = restoring(job, tmp_path, capsys, *argv)
	assert code == 2 and f'{target} is not empty' in err, (code, out, err)
	assert os.listdir(target) == ['planted']


def test_a_folder_of_a_restore_is_private_from_its_making(tmp_path):
	# FAILS: 0755
	made = os.path.join(tmp_path, 'made')
	old = os.umask(0o022)
	try:
		assert rv.make_restore_folder(made) is None
	finally:
		os.umask(old)
	assert stat.S_IMODE(os.lstat(made).st_mode) == 0o700


@pytest.mark.parametrize('disks_of', ['one', 'two'])
def test_a_disk_that_turns_read_only_from_the_copy_on_fails_the_restore(disks_of, job, tmp_path, request, capsys, fake_pool, monkeypatch):
	# FAILS: exit 0, the marker gone: syncfs() of a filesystem flagged read-only answers at once and writes nothing
	pool, a, b = two_disks_of_modes(job, fake_pool)
	argv, target = form_on(job, pool, (a, b), 'a_destination')
	if disks_of == 'one':
		fake_pool.leave(job.monitor, b)
	else:
		# b on a filesystem of its own, the one that turns: a look at the first disk alone does not see it
		moved = os.path.join(request.getfixturevalue('other_filesystem'), 'b')
		shutil.move(b, moved)
		listed = fake_pool.pools[pool.pool]
		listed[listed.index(b)] = b = moved
		fake_pool.add_mount(moved)
	turning = os.stat(a if disks_of == 'one' else b).st_dev
	turned, fstatvfs = [], os.fstatvfs
	def flagged(fd):
		return SimpleNamespace(f_flag=os.ST_RDONLY) if turned and os.fstat(fd).st_dev == turning else fstatvfs(fd)
	monkeypatch.setattr(os, 'fstatvfs', flagged)
	finish_restore_copies = rv.finish_restore_copies
	with monkeypatch.context() as patched:
		patched.setattr(rv, 'finish_restore_copies', lambda *args: turned.append(True) or finish_restore_copies(*args))
		code, out, err = restoring(job, tmp_path, capsys, *argv)
	assert code == 1 and err.count('has turned read-only since the restore began: what was restored may not be on it') == 1, (code, out, err)
	assert os.path.lexists(os.path.join(target, rv.RESTORE_MARKER_NAME))
	# read-only from before the claim, a disk kept so on purpose: goes on
	code, out, err = restoring(job, tmp_path, capsys, *argv)
	assert (code, err) == (0, ''), (code, out, err)


def test_a_part_on_a_disk_of_mode_ro_alone_gives_no_warning(job, tmp_path, capsys, fake_pool, monkeypatch):
	# FAILS: a warning, though the one part was given everything by the restore's own calls and only the pool's call failed (EROFS)
	pool, a, b = two_disks_of_modes(job, fake_pool)
	argv, target = form_on(job, pool, (a, b), 'accept')
	for disk in (pool.pool, b):
		os.makedirs(os.path.join(disk, 'out', 'proj', 'sub'), exist_ok=True)
		# private, as the run whose unfinished output this is left it
		os.chmod(os.path.join(disk, 'out', 'proj'), 0o700)
	fake_pool.set_mode(job.monitor, b, 'RO')
	union_of_folders(monkeypatch, fake_pool, job.monitor)
	code, out, err = restoring(job, tmp_path, capsys, *argv)
	assert (code, err) == (0, ''), (code, out, err)


@pytest.mark.parametrize('mode', [0o1777, 0o777])
def test_a_restore_at_a_pools_root_asks_the_folder_above_its_disks_as_off_a_pool(mode, job, tmp_path, capsys, fake_pool):
	# FAILS at [1777]: refused, though each disk's own name is there and nobody else can take it
	pool, a, b = two_disks_of_modes(job, fake_pool)
	argv, target = form_on(job, pool, (a, b), 'the_whole_job')
	above = os.path.dirname(a)
	os.chmod(above, mode)
	try:
		code, out, err = restoring(job, tmp_path, capsys, *argv)
	finally:
		os.chmod(above, 0o755)
	if mode == 0o777:
		assert code != 0 and f'another user can change {above};' in err, (code, out, err)
		assert os.listdir(target) == []
	else:
		assert code == 0, (code, out, err)
		assert_restored('the_whole_job', target)


def test_a_link_on_a_disk_is_unsafe_whatever_mode_is_reported_for_it(tmp_path, monkeypatch):
	# a link whose filesystem reports 0755 for it (on Linux's own ones 0777, which the rule for a write bit would name as well)
	top = os.path.realpath(tmp_path)
	link = os.path.join(top, 'link')
	os.symlink(top, link)
	lstat = os.lstat
	def looking(path, *args, **kwargs):
		st = lstat(path, *args, **kwargs)
		if not stat.S_ISLNK(st.st_mode):
			return st
		fields, named = st.__reduce__()[1]
		return os.stat_result((stat.S_IFLNK | 0o755, *fields[1:]), named)
	monkeypatch.setattr(os, 'lstat', looking)
	assert rv.unsafe_folder_on_path(link, top) == link


def test_a_files_restore_over_a_folder_made_while_the_version_was_picked_is_refused_under_the_lock(job, tmp_path, capsys, fake_pool, monkeypatch):
	# a version's file in place where a folder stands by the look under the lock: its move aside is asked of rename's policy there, nothing moved; with the
	# policy put right, the folder is moved aside and the file restored
	pool, a, b = two_disks(job, fake_pool)
	argv, target = form_on(job, pool, (a, b), 'a_file')
	fake_pool.set_option(job.monitor, 'func.rename', 'epmfs')
	choose = rv.choose_version
	def choosing(*args, **kwargs):
		os.unlink(os.path.join(a, 'proj', 'a.txt'))
		for disk in (a, b):
			write_tree(os.path.join(disk, 'proj', 'a.txt'), {'held': 'now'})
		pool.show()
		return choose(*args, **kwargs)
	patch = (monkeypatch, job.monitor, [a, b])
	with monkeypatch.context() as patched:
		patched.setattr(rv, 'choose_version', choosing)
		code, out, err = restoring(job, tmp_path, capsys, *argv, patch=patch)
	text = rename_policy_refusal(target, pool.pool, 'epmfs')
	assert (code, out, err) == (rv.EXIT_COMMAND_FAILED, '', text), (code, out, err)
	assert os.path.isdir(target) and not moved_aside(target)
	fake_pool.set_option(job.monitor, 'func.rename', 'epall')
	code, out, err = restoring(job, tmp_path, capsys, *argv, patch=patch)
	assert (code, err) == (0, ''), (code, out, err)
	assert_restored('a_file', target)
	assert len(moved_aside(target)) == 1


@pytest.mark.parametrize('form', ['picked_up', 'accept'])
@pytest.mark.parametrize('how', ['by_its_mount', 'by_its_mode'])
def test_an_unfinished_restore_whole_on_one_disk_that_takes_no_change_is_said_and_ends_once_it_does(how, form, job, tmp_path, capsys, fake_pool, monkeypatch):
	# FAILS: a traceback for [accept], and no way out named for [picked_up]: the claim's own chmod through the pool is refused before any part is reached
	pool, a, b = two_disks_of_modes(job, fake_pool)
	argv, target = form_on(job, pool, (a, b), form)
	assert not os.path.lexists(os.path.join(b, 'out', 'proj'))
	def takes(no):
		if how == 'by_its_mount':
			fake_pool.set_read_only(a, no)
		else:
			fake_pool.set_mode(job.monitor, a, 'RO' if no else 'RW')
	takes(True)
	union_of_folders(monkeypatch, fake_pool, job.monitor)
	code, out, err = restoring(job, tmp_path, capsys, *argv)
	# asked and changed on the part itself first: a disk whose mount takes no change is named there, one that is RO by the pool's list alone by the pool's own answer
	assert (code, err) == (rv.EXIT_COMMAND_FAILED, takes_no_change_text(os.path.join(a, 'out', 'proj'), target, errno.EROFS, pool.pool, a, marker=True) if how == 'by_its_mount' else
		f'{target} takes no change now ({os.strerror(errno.EROFS)}). This run restored nothing; once it can be written '
		'again, run the restore again\n'), (code, out, err)
	assert os.path.lexists(os.path.join(target, rv.RESTORE_MARKER_NAME))
	takes(False)
	code, out, err = restoring(job, tmp_path, capsys, *argv)
	assert (code, err) == (0, ''), (code, out, err)
	assert_restored(form, target)


@pytest.mark.parametrize('marker', ['on_the_other_disk', 'on_it'])
def test_a_disk_that_died_holding_part_of_an_unfinished_restore_is_taken_out_by_the_command_printed(marker, job, tmp_path, capsys, fake_pool, monkeypatch):
	# FAILS: the text said to run again once that disk can be written again, which a disk that is gone for good never can
	pool, a, b = two_disks_of_modes(job, fake_pool)
	argv, target = form_on(job, pool, (a, b), 'picked_up')
	part = os.path.join(b, 'out', 'proj')
	os.mkdir(part, 0o700)
	write_tree(part, {'old.txt': 'put here by the earlier run'})
	if marker == 'on_it':
		# pin: a dead disk answers no lexists(), so the way out is said as for any other: the pool shows no marker of it, and no run reaches it
		os.rename(os.path.join(a, 'out', 'proj', rv.RESTORE_MARKER_NAME), os.path.join(part, rv.RESTORE_MARKER_NAME))
	def failing(real):
		def call(path, *args, **kwargs):
			if not isinstance(path, int) and (os.fsdecode(path) + '/').startswith(b + '/'):
				raise OSError(errno.EIO, os.strerror(errno.EIO), path)
			return real(path, *args, **kwargs)
		return call
	with monkeypatch.context() as dead:
		for name in ('open', 'lstat', 'stat', 'listdir'):
			dead.setattr(os, name, failing(getattr(os, name)))
		code, out, err = restoring(job, tmp_path, capsys, *argv)
	assert (code, out) == (rv.EXIT_COMMAND_FAILED, '') and takes_no_change_text(part, target, errno.EIO, pool.pool, b) in err, (code, out, err)
	if marker == 'on_it':
		return
	# out of the list, nothing looks at it again
	pool.run_command_of(err)
	assert fake_pool.pools[pool.pool] == [a]
	code, out, err = restoring(job, tmp_path, capsys, *argv)
	assert code == 0, (code, out, err)
	assert_restored('picked_up', target)


@pytest.mark.parametrize('disk', ['read_only', 'dead'])
def test_accept_after_the_take_out_keeps_the_folder_without_that_disks_files_as_the_text_says(disk, job, tmp_path, capsys, fake_pool, monkeypatch):
	# FAILS: the text does not say it, and --accept run again after the command ends with exit 0, b's copy gone from the folder kept
	pool, a, b = two_disks_of_modes(job, fake_pool)
	argv, target = form_on(job, pool, (a, b), 'accept')
	part = os.path.join(b, 'out', 'proj')
	os.mkdir(part, 0o700)
	write_tree(part, {'sub/b.txt': 'b-v0'})
	pool.show()
	os.chmod(target, 0o700)
	assert os.path.isfile(os.path.join(target, 'sub', 'b.txt'))
	def failing(real):
		def call(path, *args, **kwargs):
			if not isinstance(path, int) and (os.fsdecode(path) + '/').startswith(b + '/'):
				raise OSError(errno.EIO, os.strerror(errno.EIO), path)
			return real(path, *args, **kwargs)
		return call
	with monkeypatch.context() as patched:
		fake_pool.set_read_only(b)
		union_of_folders(patched, fake_pool, job.monitor)
		if disk == 'dead':
			for name in ('open', 'lstat', 'stat', 'listdir'):
				patched.setattr(os, name, failing(getattr(os, name)))
		code, out, err = restoring(job, tmp_path, capsys, *argv)
	error = errno.EROFS if disk == 'read_only' else errno.EIO
	assert (code, out) == (rv.EXIT_COMMAND_FAILED, '') and takes_no_change_text(part, target, error, pool.pool, b, accept=True) in err, (code, out, err)
	# followed: the command as printed, then --accept again, which keeps the folder without what b holds
	pool.run_command_of(err)
	assert fake_pool.pools[pool.pool] == [a]
	os.chmod(target, 0o700)
	union_of_folders(monkeypatch, fake_pool, job.monitor)
	code, out, err = restoring(job, tmp_path, capsys, *argv)
	assert code == 0, (code, out, err)
	assert tree(target) == {'a.txt': 'a-v0'}


def test_accept_warns_of_a_folder_handed_over_in_the_pools_view_alone(job, tmp_path, capsys, fake_pool, monkeypatch):
	# FAILS: passed over with no word, b's part keeping the restore's mode and owner. A run stopped once both parts of proj/sub were handed over, b's then
	# stood in as not given its owner (a disk that refused it): the part the pool shows has the owner, b's has not: warned of, left as it is
	class Killed(BaseException):
		pass
	pool, a, b = two_disks_of_modes(job, fake_pool)
	argv, target = form_on(job, pool, (a, b), 'a_destination')
	owners, _ = union_of_folders(monkeypatch, fake_pool, job.monitor)
	owned_by_another(monkeypatch, job, pool, owners)
	left, restore_folder_meta = [2], rv.restore_folder_meta
	def killed(*args, **kwargs):
		reason = restore_folder_meta(*args, **kwargs)
		left[0] -= 1
		if left[0] == 0:
			raise Killed
		return reason
	monkeypatch.setattr(rv, 'restore_folder_meta', killed)
	with pytest.raises(Killed):
		restoring(job, tmp_path, capsys, *argv)
	del owners[os.path.join(b, 'out', 'proj', 'sub')]
	code, out, err = restoring(job, tmp_path, capsys, *argv, '--accept')
	part = os.path.join(b, 'out', 'proj', 'sub')
	assert code == 0 and err.count('WARNING') == 1 and f'proj/sub: {part}, its part on a disk of the pool, belongs to {os.geteuid()}:' in err, (code, out, err)
	assert 'not to 1234:' in err and f'{part}, its part on a disk' in err and 'Restore this folder again into another folder' in err and 'chown' not in err, (code, out, err)


@pytest.mark.parametrize('form', ['picked_up', 'the_whole_job', 'accept'])
def test_a_part_of_another_users_is_not_restored_into(form, job, tmp_path, capsys, fake_pool, monkeypatch):
	# FAILS: restored into it, its owner reading and changing what root writes there. The owner is stood in, as the test's user can give a folder to no other.
	# Below the pool's root the way out is one act in a folder of root's; [the_whole_job] at a disk's own root the folder is closed before its things are moved, as
	# that user can put a name there until then. [accept] FAILS on 00ed330: the way out moves things away, and says nothing of what --accept then keeps
	pool, a, b = two_disks_of_modes(job, fake_pool)
	argv, target = form_on(job, pool, (a, b), form)
	part = b if form == 'the_whole_job' else os.path.join(b, 'out', 'proj')
	if form != 'the_whole_job':
		os.mkdir(part)
	os.chmod(part, 0o755)
	shown_as_uid_1234(monkeypatch, part)
	code, out, err = restoring(job, tmp_path, capsys, *argv)
	# the whole job says first where it writes
	assert code == rv.EXIT_COMMAND_FAILED and f'{part}, what {target} is on a disk of its pool, belongs to uid 1234: not restoring into it.' in err, (code, out, err)
	way =(f'give that folder to uid {os.geteuid()} (chown), close it (chmod 700), then move what it holds, hidden names too, off that disk' if form == 'the_whole_job'
		else 'move it away there')
	assert f'restore into another folder, or {way} and run the restore again{KEPT if form == "accept" else ""}\n' in err, err
	assert os.listdir(part) == [] and stat.S_IMODE(os.lstat(part).st_mode) == 0o755
	assert os.path.lexists(os.path.join(target, rv.RESTORE_MARKER_NAME)) == (form != 'the_whole_job')


def test_a_whole_job_goes_on_where_the_roots_others_can_write_are_made_private_on_each_disk(job, tmp_path, capsys, fake_pool, monkeypatch):
	# pin of the look after the claim: both disks' roots 0777 and writable, a chmod through the pool picking one disk: each part is made private itself, and the
	# chmod through the pool asked again shows it so
	pool, a, b = two_disks_of_modes(job, fake_pool)
	argv, target = form_on(job, pool, (a, b), 'the_whole_job')
	for root in (pool.pool, a, b):
		os.chmod(root, 0o777)
	fake_pool.set_option(job.monitor, 'func.chmod', 'epmfs')
	union_of_folders(monkeypatch, fake_pool, job.monitor)
	code, out, err = restoring(job, tmp_path, capsys, *argv)
	assert code == 0, (code, out, err)
	assert_restored('the_whole_job', target)


# ---- round 0.56.3, spec D5, the third build: every disk is asked before anything is changed, by one rule for the way to the folder, and a refusal after the
# claim's changes puts them back

def modes(*folders):
	return [stat.S_IMODE(os.lstat(folder).st_mode) for folder in folders]


def test_a_sticky_folder_is_an_excuse_above_a_disk_alone(tmp_path):
	# FAILS at the two on the disk: None, as the next name is there; another disk can lack that name, and any user can take it there
	top = os.path.realpath(tmp_path)
	disk, out = os.path.join(top, 'disk'), os.path.join(top, 'disk', 'tmp', 'out')
	os.makedirs(out)
	os.chmod(os.path.join(disk, 'tmp'), 0o1777)
	assert rv.unsafe_folder_on_path(out, disk) == os.path.join(disk, 'tmp')
	os.chmod(os.path.join(disk, 'tmp'), 0o755)
	os.chmod(disk, 0o1777)
	assert rv.unsafe_folder_on_path(out, disk) == disk
	os.chmod(disk, 0o755)
	os.chmod(top, 0o1777)
	assert rv.unsafe_folder_on_path(out, disk) is None
	# a listed disk that is not there: its own name is free in the sticky folder
	assert rv.unsafe_folder_on_path(os.path.join(top, 'gone', 'out'), os.path.join(top, 'gone')) == top


@pytest.mark.parametrize('user', ['root', 'another'])
def test_a_folder_root_is_refused_a_look_at_is_unsafe(user, tmp_path, monkeypatch):
	# FAILS for root: None. Another user's mount alone refuses root a look (stood in, as is root)
	top = os.path.realpath(tmp_path)
	out = os.path.join(top, 'disk', 'out')
	os.makedirs(out)
	lstat = os.lstat
	def looking(path, *args, **kwargs):
		if os.fsdecode(path) == out:
			raise PermissionError(errno.EACCES, os.strerror(errno.EACCES), path)
		st = lstat(path, *args, **kwargs)
		fields, named = st.__reduce__()[1]
		return os.stat_result((*fields[:4], 0, 0, *fields[6:]), named)
	monkeypatch.setattr(os, 'lstat', looking)
	monkeypatch.setattr(os, 'geteuid', lambda: 0 if user == 'root' else 1234)
	assert rv.unsafe_folder_on_path(out, os.path.join(top, 'disk')) == (out if user == 'root' else None)


@pytest.mark.parametrize('where', ['at_the_name', 'above_it'])
def test_a_link_at_a_disks_listed_name_or_above_it_is_unsafe_like_any_other(where, tmp_path):
	# FAILS: None, as this user's link was gone through, and a hop behind it was never asked
	top = os.path.realpath(tmp_path)
	os.makedirs(os.path.join(top, 'real', 'disk', 'out'))
	link = os.path.join(top, 'names')
	os.symlink(os.path.join(top, 'real', 'disk') if where == 'at_the_name' else os.path.join(top, 'real'), link)
	disk = link if where == 'at_the_name' else os.path.join(link, 'disk')
	assert rv.unsafe_folder_on_path(os.path.join(disk, 'out'), disk) == link


def test_a_file_at_a_folders_name_on_a_disk_is_refused_before_anything_is_made(job, tmp_path, capsys, fake_pool, monkeypatch):
	# FAILS: refused after the folder was made, which stayed, so the same restore again ended at "already exists"
	pool, a, b = two_disks_of_modes(job, fake_pool)
	argv, target = form_on(job, pool, (a, b), 'a_destination')
	place = os.path.join(b, 'out')
	shutil.rmtree(place, ignore_errors=True)
	write_tree(b, {'out': 'a file'})
	made, mkdir = [], os.mkdir
	monkeypatch.setattr(os, 'mkdir', lambda path, *args, **kwargs: made.append(os.fsdecode(path)) or mkdir(path, *args, **kwargs))
	code, out, err = restoring(job, tmp_path, capsys, *argv)
	assert code != 0 and f'{place} is a file, not a folder' in err, (code, out, err)
	# the look before anything is made, not the claim's after it
	assert target not in made
	assert not os.path.lexists(target)
	os.unlink(place)
	code, out, err = restoring(job, tmp_path, capsys, *argv)
	assert code == 0, (code, out, err)
	assert_restored('a_destination', target)


@pytest.mark.parametrize('how', ['stays_open', 'not_empty', 'a_file_there'])
def test_a_refused_whole_job_leaves_every_mode_as_it_was(how, job, tmp_path, capsys, fake_pool, monkeypatch):
	# FAILS: the pool's root and its parts left 0700, and [stays_open] restored: the second disk's part was not looked at after its chmod. From round 0.56.6 the pool, whose chmod the kernel
	# keeps the answer of (cache.attr), is told once the parts have their modes back
	pool, a, b = two_disks_of_modes(job, fake_pool)
	argv, target = form_on(job, pool, (a, b), 'the_whole_job')
	for root, mode in ((pool.pool, 0o775), (a, 0o775), (b, 0o777)):
		os.chmod(root, mode)
	before = modes(pool.pool, a, b)
	told, setxattr = [], os.setxattr
	monkeypatch.setattr(os, 'setxattr', lambda path, name, *args, **kwargs: name == rv.MERGERFS_FORGET_XATTR and told.append((path, modes(a, b))) or setxattr(path, name, *args, **kwargs))
	real, claim = os.fchmod, rv.claim_restore_target
	if how == 'stays_open':
		# a filesystem that takes no mode and says it did, as ntfs-3g's
		monkeypatch.setattr(os, 'fchmod', lambda fd, mode: None if os.path.realpath(f'/proc/self/fd/{fd}') == b else real(fd, mode))
		text = f'other users can write to {b}'
	elif how == 'not_empty':
		monkeypatch.setattr(rv, 'claim_restore_target', lambda at, *args: os.mkdir(os.path.join(b, 'planted')) or claim(at, *args))
		text = f'{b}, what {target} is on a disk of its pool, holds something:'
	else:
		listed = rv.open_restore_disks
		def opening(*args):
			disks = listed(*args)
			os.rename(b, f'{b}.away')
			with open(b, 'w', encoding='utf-8'):
				pass
			return disks
		monkeypatch.setattr(rv, 'open_restore_disks', opening)
		text = f'{b}, what {target} is on a disk of its pool, is not a folder'
	code, out, err = restoring(job, tmp_path, capsys, *argv)
	assert code != 0 and text in err, (code, out, err)
	# the disks' parts alone are given their modes back: a real pool shows what they have, and this stand-in's pool folder is one of its own
	assert modes(a, f'{b}.away' if how == 'a_file_there' else b) == before[1:]
	# so it keeps what the claim gave it, where the refusal came after that: the undo makes no chmod through the pool
	assert modes(pool.pool) == ([before[0]] if how == 'a_file_there' else [0o700])
	assert told == ([] if how == 'a_file_there' else [(os.path.join(pool.pool, rv.MERGERFS_CONTROL_FILE), before[1:])])
	assert os.listdir(target) == []


@pytest.mark.parametrize('listing', ['answers', 'fails'])
@pytest.mark.parametrize('named', ['the_disk_a_alone', 'both_disks', 'none_as_of_0562'])
@pytest.mark.parametrize('form', ['picked_up', 'accept'])
def test_an_unfinished_restore_with_a_part_open_to_others_that_holds_something_is_refused(form, named, listing, job, tmp_path, capsys, fake_pool, monkeypatch):
	# FAILS [both_disks, none_as_of_0562]: taken with what another user put in it. No run's claim leaves a part open, so what stands there was put there with no
	# run going, whatever disks the marker names; a part that cannot be listed counts as holding something, and is named
	pool, a, b = two_disks_of_modes(job, fake_pool)
	argv, target = form_on(job, pool, (a, b), form)
	if named != 'none_as_of_0562':
		name_disks(target, *([a] if named == 'the_disk_a_alone' else [a, b]))
	part = os.path.join(b, 'out', 'proj')
	os.mkdir(part)
	os.symlink(tmp_path, os.path.join(part, 'sub'))
	os.chmod(part, 0o777)
	before = modes(target, os.path.join(a, 'out', 'proj'), part)
	real = os.listdir
	def listdir(*args):
		if listing == 'fails' and args and not isinstance(args[0], int) and os.fsdecode(args[0]) == part:
			raise OSError(errno.EIO, os.strerror(errno.EIO), part)
		return real(*args)
	with monkeypatch.context() as patched:
		patched.setattr(os, 'listdir', listdir)
		code, out, err = restoring(job, tmp_path, capsys, *argv)
	why = ('that disk was not in the pool' if named == 'the_disk_a_alone' else
		'other users can write to it (closing it is not enough, as others could write there until now)')
	text = (f'{target} cannot be looked at on every disk of its pool ({part}: {os.strerror(errno.EIO)}).' if listing == 'fails'
		else f'{part}, what {target} is on a disk of its pool, holds something, and {why}')
	assert code == rv.EXIT_COMMAND_FAILED and err.startswith(text), (code, out, err)
	if listing == 'answers':
		# what is moved away may be the restore's own copies, which --accept would keep the folder without
		assert err.endswith(f'and run the restore again{KEPT if form == "accept" else ""}\n'), err
	assert modes(target, os.path.join(a, 'out', 'proj'), part) == before
	assert os.path.lexists(os.path.join(target, rv.RESTORE_MARKER_NAME))


def test_a_part_open_to_others_that_holds_nothing_is_closed_and_goes_on(job, tmp_path, capsys, fake_pool, monkeypatch):
	# pin beside the refusal above
	pool, a, b = two_disks_of_modes(job, fake_pool)
	argv, target = form_on(job, pool, (a, b), 'picked_up')
	os.mkdir(os.path.join(b, 'out', 'proj'))
	os.chmod(os.path.join(b, 'out', 'proj'), 0o777)
	union_of_folders(monkeypatch, fake_pool, job.monitor)
	code, out, err = restoring(job, tmp_path, capsys, *argv)
	assert code == 0, (code, out, err)
	assert_restored('picked_up', target)


def test_the_claim_changes_each_disks_part_first_and_the_pools_folder_last(job, tmp_path, capsys, fake_pool, monkeypatch):
	# the pool's answer is what the kernel keeps, for as long as cache.attr says: asked before the parts were changed it could keep the open mode
	pool, a, b = two_disks_of_modes(job, fake_pool)
	argv, target = form_on(job, pool, (a, b), 'the_whole_job')
	real, changed = os.fchmod, []
	def fchmod(fd, mode):
		if mode == 0o700:
			changed.append(os.path.realpath(f'/proc/self/fd/{fd}'))
		return real(fd, mode)
	monkeypatch.setattr(os, 'fchmod', fchmod)
	code, out, err = restoring(job, tmp_path, capsys, *argv)
	assert code == 0, (code, out, err)
	assert changed[:3] == [b, a, pool.pool]


def test_a_file_is_not_copied_onto_a_pool_whose_disks_cannot_be_listed(job, tmp_path, capsys, fake_pool):
	# FAILS: copied, then exit 1
	pool, a, b = two_disks_of_modes(job, fake_pool)
	argv, target = form_on(job, pool, (a, b), 'a_file_whose_name_is_gone')
	os.unlink(target) if os.path.lexists(target) else None
	fake_pool.unreadable(pool.pool)
	code, out, err = restoring(job, tmp_path, capsys, *argv)
	assert code == rv.EXIT_COMMAND_FAILED and f'the disks of mergerfs pool {pool.pool} cannot be listed' in err, (code, out, err)
	assert not os.path.lexists(target)


def test_a_refused_restore_in_place_removes_its_folder_and_names_what_it_moved_aside(job, tmp_path, capsys, fake_pool, monkeypatch):
	# FAILS: the folder this run made stays, and the refusal does not say where what was there is
	pool, a, b = two_disks_of_modes(job, fake_pool)
	argv, target = form_on(job, pool, (a, b), 'a_folder')
	def refusing(*args):
		raise rv.CommandError('refused here', rv.EXIT_COMMAND_FAILED)
	monkeypatch.setattr(rv, 'claim_parts', refusing)
	code, out, err = restoring(job, tmp_path, capsys, *argv)
	[aside] = moved_aside(target)
	assert (code, err.splitlines()[-1]) == (rv.EXIT_COMMAND_FAILED, f'refused here. What was at {target} is at {aside}'), (code, out, err)
	assert not os.path.lexists(target)


def test_a_name_in_the_pool_is_never_resolved_for_the_look_at_its_disks(job, tmp_path, fake_pool, monkeypatch):
	# FAILS: None. The target's name turned to a link off the pool right after the look that found none there: the disks of the folder it is in are asked all the same
	pool, a, b = two_disks_of_modes(job, fake_pool)
	argv, target = form_on(job, pool, (a, b), 'a_destination')
	os.chmod(os.path.join(a, 'out'), 0o1777)
	os.symlink(tmp_path, target)
	islink = os.path.islink
	monkeypatch.setattr(os.path, 'islink', lambda path: os.fsdecode(path) != target and islink(path))
	assert rv.unsafe_folder_on_disks(os.path.dirname(target), target) == os.path.join(a, 'out')




def served_by(fake_pool, point, uid, source='u@h', mount_id=900):
	'''A FUSE mount at point served by uid, as the stand-in's mount table names it; source, its fsname, as the kernel prints it.'''
	point = os.path.realpath(point)
	fake_pool.lines.append((point, f'{mount_id} 22 0:{mount_id} / {fstab_escape(point)} rw - fuse.sshfs {source} rw,user_id={uid},group_id={uid}\n', mount_id, mount_id * 10))
	fake_pool.write()


# the kernel escapes space, tab, newline and backslash in a name of mountinfo and nothing else: CR, VT and FF stand raw in it
def forged_line(point):
	'''What a name holding CR, then VT-parted fields, reads as to a parser that splits at them: a whole line of an ext4 mount at point.'''
	return '\r' + '\x0b'.join(['99', '1', '8:1', '/', point, 'rw', '-', 'ext4', '/dev/sda1', 'rw'])


@pytest.mark.parametrize('raw', ['\r', '\x0b', '\x0c'], ids=['cr', 'vt', 'ff'])
def test_a_name_holding_what_the_kernel_leaves_raw_is_one_field_of_one_line(raw, tmp_path, monkeypatch):
	# FAILS: the line ends at CR, or the name at VT or FF: the mount's user is not seen, or seen at another point
	table = tmp_path / 'mountinfo'
	table.write_bytes(f'22 1 8:1 / / rw - ext4 /dev/sda1 rw\n30 22 0:30 / /mnt/a{raw}b rw - fuse.sshfs x{raw}y rw,user_id=1234,group_id=1234\n'.encode())
	monkeypatch.setattr(rv, 'MOUNTINFO_PATH', str(table))
	assert rv.other_users_mounts() == {f'/mnt/a{raw}b': 1234}
	assert rv.read_mount_table()[1:] == [(f'/mnt/a{raw}b', (b'30', b'0:30', b'/', f'x{raw}y'.encode(), b'fuse.sshfs', b'1234', b'private'))]


@pytest.mark.parametrize('name', ['source', 'mount_point'])
def test_a_second_line_forged_in_a_name_is_no_row_of_the_table(name):
	# FAILS: the forged row stands on top of the vault's disk
	forged = forged_line('/mnt/vault')
	point, source = ('/home/alice/m', f'x{forged}') if name == 'source' else (f'/home/alice/x{forged}', 'x')
	table = rv.parse_mount_table(f'22 1 8:1 / / rw - ext4 /dev/sda1 rw\n30 22 8:17 / /mnt/vault rw - xfs /dev/sdb1 rw\n'
		f'40 22 0:40 / {point} rw - fuse.sshfs {source} rw,user_id=1234,group_id=1234\n'.encode())
	assert rv.mount_fingerprint(table, '/mnt/vault/job')[3] == b'/dev/sdb1'
	assert len(table) == 3


@pytest.mark.parametrize('how', ['control', 'own_mount_hidden', 'pool_made_to_vanish'])
@pytest.mark.parametrize('form', ['a_destination', 'picked_up'])
def test_a_name_with_raw_characters_hides_no_mount_and_no_pool(form, how, job, tmp_path, capsys, fake_pool):
	# FAILS but for control: restored. own_mount_hidden: the line ends at the CR before user_id; pool_made_to_vanish: a forged ext4 row stands on the pool
	pool, a, b = two_disks_of_modes(job, fake_pool)
	argv, target = form_on(job, pool, (a, b), form)
	before = stamps(a, b)
	served_by(fake_pool, b, 1234, source='x\ry' if how == 'own_mount_hidden' else 'u@h')
	if how == 'pool_made_to_vanish':
		served_by(fake_pool, str(tmp_path / 'm'), 1234, source=f'x{forged_line(pool.pool)}', mount_id=901)
	code, out, err = restoring(job, tmp_path, capsys, *argv)
	assert code != 0 and "is under a mount of uid 1234's" in err, (code, out, err)
	assert stamps(a, b) == before


@pytest.mark.parametrize('form', ['a_destination', 'a_folder', 'a_file', 'the_whole_job', 'picked_up', 'accept'])
def test_a_disk_under_another_users_mount_is_refused(form, job, tmp_path, capsys, fake_pool):
	# FAILS: restored. That user answers each look as they please (an EIO in place of the EACCES the look takes as theirs), and unmounts while root writes
	pool, a, b = two_disks_of_modes(job, fake_pool)
	argv, target = form_on(job, pool, (a, b), form)
	before = stamps(a, b)
	served_by(fake_pool, b, 1234)
	code, out, err = restoring(job, tmp_path, capsys, *argv)
	assert code != 0 and "is under a mount of uid 1234's" in err, (code, out, err)
	assert stamps(a, b) == before


def test_nothing_at_or_below_another_users_mount_on_a_disk_is_asked(job, tmp_path, capsys, fake_pool, monkeypatch):
	# FAILS: asked, at the place of the target's folder for the link's words and of the target for a second pool. That user answers each ask as they
	# please, or never, and the restore then stands still with nothing said in place of refusing: the mount is named by the mount table alone
	pool, a, b = two_disks_of_modes(job, fake_pool)
	argv, target = form_on(job, pool, (a, b), 'a_destination')
	point = os.path.realpath(os.path.join(b, 'out'))
	served_by(fake_pool, point, 1234)
	asked = []
	def spy(name, real):
		def looking(path, *args, **kwargs):
			if not isinstance(path, int) and (os.fsdecode(path) == point or os.fsdecode(path).startswith(point + '/')):
				asked.append((name, os.fsdecode(path)))
			return real(path, *args, **kwargs)
		return looking
	for name in ('lstat', 'stat', 'open', 'listdir', 'scandir', 'statvfs', 'getxattr', 'readlink'):
		monkeypatch.setattr(os, name, spy(name, getattr(os, name)))
	code, out, err = restoring(job, tmp_path, capsys, *argv)
	assert code != 0 and f"{point} is under a mount of uid 1234's" in err, (code, out, err)
	assert asked == [], asked


@pytest.mark.parametrize('source', ['u@h', 'x\ry'], ids=['plain', 'cr_in_fsname'])
@pytest.mark.parametrize('form', ['picked_up', 'accept'])
def test_a_part_that_is_another_users_mount_is_refused_at_the_claim(form, source, job, tmp_path, capsys, fake_pool):
	# FAILS: taken. The look before the claim asks the folder the target is in, and the part is the claim's
	pool, a, b = two_disks_of_modes(job, fake_pool)
	argv, target = form_on(job, pool, (a, b), form)
	part = os.path.join(b, 'out', 'proj')
	os.makedirs(part)
	os.chmod(part, 0o755)	# open and empty, so a claim before the refusal shows in its mode
	served_by(fake_pool, part, 1234, source=source)
	before = modes(target, part)
	code, out, err = restoring(job, tmp_path, capsys, *argv)
	assert code != 0 and err.startswith(f"{part}, what {target} is on a disk of its pool, is under a mount of uid 1234's:"), (code, out, err)
	assert modes(target, part) == before


@pytest.mark.parametrize('uid', ['root', 'this_users'])
def test_a_mount_of_roots_or_this_users_goes_on(uid, job, tmp_path, capsys, fake_pool):
	# pin beside the refusals above
	pool, a, b = two_disks_of_modes(job, fake_pool)
	argv, target = form_on(job, pool, (a, b), 'a_destination')
	served_by(fake_pool, b, 0 if uid == 'root' else os.geteuid())
	code, out, err = restoring(job, tmp_path, capsys, *argv)
	assert code == 0, (code, out, err)
	assert_restored('a_destination', target)


def test_other_users_mounts_are_those_on_top_that_another_user_serves(tmp_path, monkeypatch):
	# FAILS: no such helper
	table = tmp_path / 'mountinfo'
	table.write_text('22 1 8:1 / / rw - ext4 /dev/sda1 rw\n'
		'30 22 0:30 / /mnt/a rw - fuse.sshfs u@h rw,user_id=1234,group_id=1234\n'
		'31 22 0:31 / /mnt/b\\040c rw - fuseblk /dev/sdb1 rw,user_id=1235,group_id=0\n'
		'32 22 0:32 / /mnt/d rw - fuse.mergerfs pool rw,user_id=0,group_id=0\n'
		'33 22 0:33 / /mnt/e rw - fuse.sshfs u@h rw,user_id=1234,group_id=1234\n'
		'34 33 8:2 / /mnt/e rw - xfs /dev/sdc1 rw\n'
		f'35 22 0:35 / /mnt/f rw - fuse.x y rw,user_id={os.geteuid()},group_id=0\n', encoding='utf-8')
	monkeypatch.setattr(rv, 'MOUNTINFO_PATH', str(table))
	assert rv.other_users_mounts() == {'/mnt/a': 1234, '/mnt/b c': 1235}
	monkeypatch.setattr(rv, 'MOUNTINFO_PATH', str(tmp_path / 'absent'))
	assert rv.other_users_mounts() == {}


@pytest.mark.parametrize('where', ['above_the_folder', 'at_the_folder', 'at_the_target', 'at_the_target_of_the_whole_job'])
def test_off_a_pool_a_place_under_another_users_mount_is_refused(where, job, tmp_path, capsys, fake_pool):
	# FAILS: restored
	v0_of(job)
	dest = os.path.join(os.path.realpath(tmp_path), 'over', 'out')
	os.makedirs(dest)
	root = os.path.realpath(job.monitor)
	if where == 'at_the_target_of_the_whole_job':
		emptied(root)
		argv, point, target = (job.monitor, *IN_PLACE, '--yes'), root, root
	else:
		argv = (os.path.join(job.monitor, 'proj'), dest, '--version', '0')
		target = os.path.join(dest, 'proj')
		point = {'above_the_folder': os.path.dirname(dest), 'at_the_folder': dest, 'at_the_target': target}[where]
		if where == 'at_the_target':
			unfinished_at(job, target)
	served_by(fake_pool, point, 1234)
	code, out, err = restoring(job, tmp_path, capsys, *argv)
	assert code != 0 and "is under a mount of uid 1234's" in err, (code, out, err)
	# unmounted, the target itself would be the bare mount point, filled and hidden again at the next mount: another folder is the one way named
	if where.startswith('at_the_target'):
		assert err.endswith('restore into another folder\n') and 'unmount' not in err, err


def test_an_error_on_a_disk_without_another_users_mount_goes_on(tmp_path, monkeypatch):
	# pin: a dead disk is when a restore is needed
	top = os.path.realpath(tmp_path)
	out = os.path.join(top, 'disk', 'out')
	os.makedirs(out)
	lstat = os.lstat
	def looking(path, *args, **kwargs):
		if os.fsdecode(path) == out:
			raise OSError(errno.EIO, os.strerror(errno.EIO), path)
		return lstat(path, *args, **kwargs)
	monkeypatch.setattr(os, 'lstat', looking)
	monkeypatch.setattr(rv, 'other_users_mounts', dict)
	assert rv.unsafe_folder_on_path(out, os.path.join(top, 'disk')) is None


@pytest.mark.parametrize('open_above', ['the_outer_pools_disk', 'the_inner_pools_disk'])
def test_a_pool_on_a_folder_of_a_pool_has_both_pools_disks_asked(open_above, tmp_path, fake_pool):
	# FAILS at [the_inner_pools_disk]: None, the pool being found by the target's folder alone, which is the outer one's
	top = os.path.realpath(tmp_path)
	outer = os.path.join(top, 'outer')
	inner = os.path.join(outer, 'inner')
	os.makedirs(inner)
	stores = {name: os.path.join(top, name, 'disk') for name in ('the_outer_pools_disk', 'the_inner_pools_disk')}
	for pool, name in ((outer, 'the_outer_pools_disk'), (inner, 'the_inner_pools_disk')):
		os.makedirs(stores[name])
		fake_pool.add(pool, [stores[name]])
	assert rv.unsafe_folder_on_disks(outer, inner) is None
	above = os.path.dirname(stores[open_above])
	os.chmod(above, 0o777)
	assert rv.unsafe_folder_on_disks(outer, inner) == above


def test_the_pool_holding_a_folder_is_found_in_the_mount_table_not_by_its_name(job, tmp_path, fake_pool):
	# FAILS: None. The folder's name is turned to a link off the pool after the walk of the way, as one who may write there can: the pool holding it
	# is still asked, as the mount table names it
	pool, a, b = two_disks_of_modes(job, fake_pool)
	argv, target = form_on(job, pool, (a, b), 'a_destination')
	folder = os.path.dirname(target)
	os.chmod(b, 0o777)
	assert rv.unsafe_folder_on_disks(folder, target) == b
	os.rename(folder, folder + '.away')
	os.symlink(tmp_path, folder)
	assert rv.unsafe_folder_on_disks(folder, target) == b


@pytest.mark.parametrize('error', ['no_control_file', 'another'])
def test_a_pools_list_that_cannot_be_read_names_the_way_out_of_a_bind_mount_of_its_folder(error, job, tmp_path, capsys, fake_pool):
	# FAILS at no_control_file: the text says only to run again once the disks can be listed, which no bind mount of a pool's folder ever can (its
	# control file is at the pool's root alone); another error keeps that text
	pool, a, b = two_disks_of_modes(job, fake_pool)
	argv, target = form_on(job, pool, (a, b), 'a_destination')
	fake_pool.unreadable(pool.pool, errno.ENOENT if error == 'no_control_file' else errno.EIO)
	before = stamps(a, b)
	code, out, err = restoring(job, tmp_path, capsys, *argv)
	bind = "where that is a bind mount of a pool's folder, which lists no disks, restore to the folder's own path in the pool"
	assert (code, out) == (rv.EXIT_COMMAND_FAILED, '') and err.startswith(f'Not restoring to {target}: the disks of mergerfs pool {pool.pool} cannot be listed ('), (code, out, err)
	assert (bind in err) == (error == 'no_control_file') and ('once they can be, run the restore again' in err) == (error == 'another'), err
	assert err.endswith(', or restore into a folder off the pool\n') and stamps(a, b) == before


@pytest.mark.parametrize('form', ['a_destination', 'a_folder', 'accept'])
def test_the_way_to_the_target_is_asked_again_under_the_restore_lock(form, job, tmp_path, capsys, fake_pool, monkeypatch):
	# FAILS: restored, as the second look stood between the pick and the wait for the lock
	pool, a, b = two_disks_of_modes(job, fake_pool)
	argv, target = form_on(job, pool, (a, b), form)
	opened = b if form == 'a_folder' else os.path.join(b, 'out')
	os.makedirs(opened, exist_ok=True)
	picked, choose, locks = [], rv.choose_version, rv.command_restore_locks
	monkeypatch.setattr(rv, 'choose_version', lambda *args: picked.append(True) or choose(*args))
	def locking(*args):
		# once the version is picked: while the restore waits for its lock
		if picked:
			os.chmod(opened, 0o777)
		return locks(*args)
	monkeypatch.setattr(rv, 'command_restore_locks', locking)
	before = stamps(a)
	code, out, err = restoring(job, tmp_path, capsys, *argv)
	assert code == 2 and f'another user can change {opened}' in err, (code, out, err)
	assert stamps(a) == before


def test_a_refusal_never_opens_a_private_part_that_holds_something(tmp_path, monkeypatch):
	# FAILS where the undo's first call goes through the pool: the first listed part is open and empty, so the pool shows the folder open, the second is
	# private and holds copies, and the third takes no change. Under a chmod policy that acts on all, that call opens the second
	target, *parts = (os.path.join(tmp_path, name, 'proj') for name in ('pool', 'one', 'two', 'three'))
	for folder, mode in zip((target, *parts), (0o777, 0o777, 0o700, 0o700)):
		os.makedirs(folder)
		os.chmod(folder, mode)
	for part in parts[1:]:
		write_tree(part, {'held': 'x'})
	before, seen, chmod = modes(*parts), [], os.chmod
	def fchmod(fd, mode):
		path = os.path.realpath(f'/proc/self/fd/{fd}')
		if path == os.path.realpath(parts[2]):
			raise OSError(errno.EROFS, os.strerror(errno.EROFS))
		for place in ([target, *parts[:2]] if path == os.path.realpath(target) else [path]):
			chmod(place, mode)
		seen.append(modes(*parts))
	monkeypatch.setattr(os, 'fchmod', fchmod)
	lock = os.open(target, os.O_RDONLY | os.O_DIRECTORY)
	try:
		with pytest.raises(rv.CommandError):
			rv.claim_parts(target, lock, SimpleNamespace(held=[(os.path.dirname(part), part) for part in parts], pool=os.path.dirname(target)), True, SimpleNamespace(disks=None, accepted=False))
	finally:
		os.close(lock)
	assert modes(*parts) == before
	assert not [now for between in seen for now, then in zip(between, before) if now & 0o077 & ~then], seen


@pytest.mark.parametrize('where', ['off_a_pool', 'on_a_pool_none_of_whose_disks_could_be_opened'])
def test_a_refusal_after_the_claims_change_gives_the_folder_its_mode_back(where, tmp_path, monkeypatch):
	# FAILS on a pool: nothing was noted to give back where no disk's part could be opened, so the whole job's root, not empty once claimed, stays 0700. The pool is told once it has its mode back
	target, part = str(tmp_path / 'root'), str(tmp_path / 'disk')
	os.makedirs(os.path.join(target, 'planted'))
	# the folder of the user that stands in for this process's below: as root it would be root's, which that user may not give a mode to
	if not os.geteuid():
		os.chown(target, 65534, -1)
	os.chmod(target, 0o775)
	os.mkdir(part)
	held = [] if where == 'off_a_pool' else [(part, part)]
	lock, opening, told = os.open(target, os.O_RDONLY | os.O_DIRECTORY), os.open, []
	def refused_a_look(path, *args, **kwargs):
		if path == part:
			raise PermissionError(errno.EACCES, os.strerror(errno.EACCES), path)
		return opening(path, *args, **kwargs)
	monkeypatch.setattr(os, 'open', refused_a_look)
	# a user other than root, as root is not refused such a look
	monkeypatch.setattr(os, 'geteuid', lambda: 65534)
	monkeypatch.setattr(rv, 'forget_pool_cache', lambda path: told.extend(modes(path)))
	try:
		with pytest.raises(rv.CommandError, match='is not empty'):
			rv.claim_parts(target, lock, SimpleNamespace(held=held, pool=target if held else None), False, SimpleNamespace(disks=None), first=True)
	finally:
		os.close(lock)
	assert modes(target) == [0o775] and told == ([0o775] if held else [])


@pytest.mark.parametrize('owner, mounted', [(1234, False), (0, False), (0, True)], ids=['anothers', 'roots', 'another_users_mount_that_says_roots'])
def test_a_lost_and_found_counts_as_nothing_only_as_roots_or_this_users(owner, mounted, job, tmp_path, capsys, fake_pool, monkeypatch):
	# FAILS at anothers and at the mount: restored. Who has it open changes names in it while the restore writes through the pool, however private the root is made. A
	# mount of another user's on it answers as they please, as root's closed, empty folder, and is not looked at
	pool, a, b = two_disks_of_modes(job, fake_pool)
	argv, target = form_on(job, pool, (a, b), 'the_whole_job')
	found = os.path.join(os.path.realpath(b), 'lost+found')
	os.mkdir(found, 0o700)
	if mounted:
		served_by(fake_pool, found, 1234)
	asked = []
	lstat = os.lstat
	def looking(path, *args, **kwargs):
		st = lstat(path, *args, **kwargs)
		if os.fsdecode(path) != found:
			return st
		asked.append(path)
		fields, rest = st.__reduce__()[1]
		return os.stat_result((*fields[:4], owner, owner, *fields[6:]), rest)
	monkeypatch.setattr(os, 'lstat', looking)
	code, out, err = restoring(job, tmp_path, capsys, *argv)
	if owner or mounted:
		assert code != 0 and f'{os.path.realpath(b)}, what {target} is on a disk of its pool, holds something:' in err, (code, out, err)
		assert not (mounted and asked), asked
	else:
		assert code == 0, (code, out, err)


def test_a_refusal_part_way_through_the_claim_leaves_each_of_three_disks_its_mode(job, tmp_path, capsys, fake_pool, monkeypatch):
	# FAILS: the undo's first call, through the pool, set every part under a chmod policy that acts on all, and a part not reached yet was never given its own back
	v0_of(job)
	pool = ShownPool(fake_pool, job.monitor, ['a', 'b', 'c'])
	a, b, c = pool.disks
	pool.hold(a, {'proj/a.txt': 'a-now', 'out/': None})
	pool.hold(b, {'out/': None})
	pool.hold(c, {'out/': None})
	unfinished_at(job, os.path.join(a, 'out', 'proj'))
	parts = [os.path.join(disk, 'out', 'proj') for disk in (a, b, c)]
	for part in parts[1:]:
		os.mkdir(part)
	write_tree(parts[2], {'held': 'x'})
	for part, mode in zip(parts, (0o700, 0o710, 0o705)):
		os.chmod(part, mode)
	pool.show()
	target, before = os.path.join(pool.pool, 'out', 'proj'), modes(*parts)
	chmod, seen = os.chmod, []
	def fchmod(fd, mode):
		path = os.path.realpath(f'/proc/self/fd/{fd}')
		# the last listed disk, the first one changed, takes no change: the other two are not reached, and the pool shows the first one's mode alone
		if path == parts[2] and mode == 0o700:
			raise OSError(errno.EROFS, os.strerror(errno.EROFS))
		for place in ([target, *parts] if path == target else [path]):
			chmod(place, mode)
		seen.append(modes(*parts))
	monkeypatch.setattr(os, 'fchmod', fchmod)
	code, out, err = restoring(job, tmp_path, capsys, os.path.join(job.monitor, 'proj'), os.path.join(job.monitor, 'out'), '--version', '0')
	assert code == rv.EXIT_COMMAND_FAILED and 'is on a disk that takes no change now' in err, (code, out, err)
	assert seen and modes(*parts) == before
	assert not [now for between in seen for now, then in zip(between, before) if now & 0o077 & ~then], seen


@pytest.mark.parametrize('form', ['a_destination', 'the_whole_job'])
def test_a_sound_restore_killed_before_any_of_its_changes_is_never_refused_when_run_again(form, job, tmp_path, capsys, fake_pool, monkeypatch):
	# pin beside the refusal of a marked part that was open: no kill of a run leaves one. A child is ended, as by a kill, before each change in turn
	pool, a, b = two_disks_of_modes(job, fake_pool)
	argv, target = form_on(job, pool, (a, b), form)
	union_of_folders(monkeypatch, fake_pool, job.monitor)
	left, names = [0], ('mkdir', 'rmdir', 'fchmod', 'chmod', 'chown', 'utime', 'setxattr', 'rename', 'replace', 'unlink', 'symlink', 'link')
	def ending(call):
		def change(*args, **kwargs):
			if left[0]:
				left[0] -= 1
				if not left[0]:
					os._exit(77)
			return call(*args, **kwargs)
		return change
	for name in names:
		monkeypatch.setattr(os, name, ending(getattr(os, name)))
	def reset():
		if form == 'the_whole_job':
			for root in (pool.pool, a, b):
				emptied(root)
				os.chmod(root, 0o755)
		else:
			for disk in (pool.pool, a, b):
				shutil.rmtree(os.path.join(disk, 'out', 'proj'), ignore_errors=True)
	reset()
	steps = 0
	while True:
		steps += 1
		child = os.fork()
		if not child:
			left[0] = steps
			status = 1
			try:
				status = restoring(job, tmp_path, capsys, *argv)[0]
			finally:
				os._exit(status)
		status = os.waitstatus_to_exitcode(os.waitpid(child, 0)[1])
		if status != 77:
			assert status == 0, (steps, status)
			break
		code, out, err = restoring(job, tmp_path, capsys, *argv)
		# a kill before the marker is made, or after it is taken, leaves what a run refuses as already there; never a refusal of the claim's
		assert code == 0 or 'already exists' in err or 'only into an empty folder' in err, (steps, code, out, err)
		reset()
	assert steps > 10, steps


def test_a_folder_that_stays_open_after_its_chmod_is_refused_off_a_pool_too(job, tmp_path, capsys, monkeypatch):
	# FAILS: restored, the look after the change being asked on a pool alone
	v0_of(job)
	root = os.path.realpath(job.monitor)
	emptied(root)
	os.chmod(root, 0o777)
	real = os.fchmod
	# a filesystem that takes no mode and says it did, as NTFS mounted umask=000
	monkeypatch.setattr(os, 'fchmod', lambda fd, mode: None if os.path.realpath(f'/proc/self/fd/{fd}') == root else real(fd, mode))
	code, out, err = restoring(job, tmp_path, capsys, job.monitor, *IN_PLACE, '--yes')
	assert code == rv.EXIT_COMMAND_FAILED and f'other users can write to {root},' in err, (code, out, err)
	assert os.listdir(root) == []


@pytest.mark.parametrize('user', ['root', 'another'])
def test_a_part_root_is_refused_a_look_at_is_refused_and_a_users_is_left_to_the_pool(user, tmp_path, monkeypatch):
	# pin: the claim's ask of a part that cannot be opened
	target, part = os.path.join(tmp_path, 'target'), os.path.join(tmp_path, 'disk', 'target')
	for folder in (target, part):
		os.makedirs(folder, 0o755)
		os.chmod(folder, 0o755)
	lock = os.open(target, os.O_RDONLY | os.O_DIRECTORY)
	opening = os.open
	def refused_a_look(path, *args, **kwargs):
		if path == part:
			raise PermissionError(errno.EACCES, os.strerror(errno.EACCES), path)
		return opening(path, *args, **kwargs)
	monkeypatch.setattr(os, 'open', refused_a_look)
	# stood in for both, as the tests run as root too
	monkeypatch.setattr(os, 'geteuid', lambda: 0 if user == 'root' else 65534)
	disks = SimpleNamespace(held=[(os.path.dirname(part), part)], pool=os.path.dirname(target))
	try:
		if user == 'root':
			with pytest.raises(rv.CommandError, match='cannot be looked at: not restoring into it.*let root look at it there and run the restore again'):
				rv.claim_parts(target, lock, disks, False, SimpleNamespace(disks=None))
			assert modes(target, part) == [0o755, 0o755]
		else:
			assert rv.claim_parts(target, lock, disks, False, SimpleNamespace(disks=None)) == []
			assert modes(target, part) == [0o700, 0o755]
	finally:
		os.close(lock)


def marker_record(target):
	with open(os.path.join(target, rv.RESTORE_MARKER_NAME), encoding='ascii') as file:
		return json.load(file)


def name_disks(target, *disks):
	'''The marker of the unfinished restore at target, made to name disks as the ones it began on.'''
	record = dict(marker_record(target), disks=list(disks))
	with open(os.path.join(target, rv.RESTORE_MARKER_NAME), 'w', encoding='ascii') as file:
		json.dump(record, file)


@pytest.mark.parametrize('mode', [0o700, 0o755, 0o777])
@pytest.mark.parametrize('form', ['picked_up', 'accept'])
def test_a_disk_that_came_back_keeps_its_newer_file_and_is_refused_until_it_is_moved_away(form, mode, job, tmp_path, capsys, fake_pool, monkeypatch):
	# FAILS: at 0700 the operator's newer file is replaced by the version's, exit 0. The marker names the disk the restore began on
	pool, a, b = two_disks_of_modes(job, fake_pool)
	argv, target = form_on(job, pool, (a, b), form)
	name_disks(target, a)
	part = os.path.join(b, 'out', 'proj')
	os.mkdir(part)
	write_tree(part, {'a.txt': 'newer'})
	os.chmod(part, mode)
	union_of_folders(monkeypatch, fake_pool, job.monitor)
	code, out, err = restoring(job, tmp_path, capsys, *argv)
	assert code == rv.EXIT_COMMAND_FAILED and f'{part}, what {target} is on a disk of its pool, holds something, and that disk was not in the pool' in err, (code, out, err)
	with open(os.path.join(part, 'a.txt'), encoding='utf-8') as file:
		assert file.read() == 'newer'
	assert stat.S_IMODE(os.stat(part).st_mode) == mode
	os.unlink(os.path.join(part, 'a.txt'))
	code, out, err = restoring(job, tmp_path, capsys, *argv)
	assert code == 0, (code, out, err)


@pytest.mark.parametrize('marked', ['names_both', 'names_none'])
@pytest.mark.parametrize('mode', [0o755, 0o700])
def test_a_part_of_a_disk_the_restore_began_on_goes_on_whatever_its_mode(mode, marked, job, tmp_path, capsys, fake_pool, monkeypatch):
	# FAILS at 0755: refused. names_none is 0.56.2's marker, which counts every disk
	pool, a, b = two_disks_of_modes(job, fake_pool)
	argv, target = form_on(job, pool, (a, b), 'picked_up')
	if marked == 'names_both':
		name_disks(target, a, b)
	part = os.path.join(b, 'out', 'proj')
	os.makedirs(os.path.join(part, 'sub'), exist_ok=True)
	os.chmod(part, mode)
	union_of_folders(monkeypatch, fake_pool, job.monitor)
	code, out, err = restoring(job, tmp_path, capsys, *argv)
	assert code == 0, (code, out, err)


def test_the_marker_names_its_disks_as_written_and_refuses_another_form(job):
	v0_of(job)
	folder = os.path.join(job.monitor, 'out')
	os.mkdir(folder)
	[v0] = rv.list_versions(job.job_vault)
	for disks in ([], ['/mnt/a', os.fsdecode(b'/mnt/\xff')]):
		rv.write_restore_marker(folder, job.job_name, 'proj', v0, disks=disks)
		assert rv.read_restore_marker(folder)['disks'] == disks
	for wrong in ('/mnt/a', [1], None):
		record = dict(marker_record(folder), disks=wrong)
		with open(os.path.join(folder, rv.RESTORE_MARKER_NAME), 'w', encoding='ascii') as file:
			json.dump(record, file)
		with pytest.raises(rv.CommandError, match='its list of disks is not a list of paths'):
			rv.read_restore_marker(folder)


def handles_read_only(monkeypatch, fake_pool, disk):
	'''os.fstatvfs of a handle on disk answers ST_RDONLY while the stand-in pool has it read-only, as the kernel's does (FakePool answers statvfs alone).'''
	real = os.fstatvfs
	def fstatvfs(fd):
		found = real(fd)
		path = os.path.realpath(f'/proc/self/fd/{fd}')
		if not (path + '/').startswith(disk + '/') or not fake_pool.is_read_only(path):
			return found
		return os.statvfs_result(tuple(found[:8]) + (found.f_flag | os.ST_RDONLY,) + tuple(found[9:]), {'f_fsid': found.f_fsid})
	monkeypatch.setattr(os, 'fstatvfs', fstatvfs)


@pytest.mark.parametrize('mode', [0o777, 0o2775])
@pytest.mark.parametrize('form', ['the_whole_job', 'picked_up', 'accept'])
@pytest.mark.parametrize('listed', ['first', 'last'])
def test_a_part_open_to_others_on_a_read_only_disk_is_refused_before_a_copy_until_it_is_closed(listed, form, mode, job, tmp_path, capsys, fake_pool, monkeypatch):
	# FAILS: restored into it, the disk joining the marker's list with its part open, so a user who can write there, once the disk is writable, puts a link in
	# it. A read-only disk gets no other mode, and a disk listed through a read-only bind mount of a disk writable elsewhere takes her link while the job copies
	# [first] FAILS where the pool's folder, which has the first listed disk's mode, is asked before the parts: the text names the target and no disk
	pool, a, b = two_disks_of_modes(job, fake_pool)
	kept, other = (a, b) if listed == 'first' else (b, a)
	# the unfinished restore, its marker, on the disk that takes changes
	argv, target = form_on(job, pool, (other, kept), form)
	part = kept if form == 'the_whole_job' else os.path.join(kept, 'out', 'proj')
	if form != 'the_whole_job':
		os.mkdir(part)
	os.chmod(part, mode)
	fake_pool.set_read_only(kept)
	handles_read_only(monkeypatch, fake_pool, kept)
	union_of_folders(monkeypatch, fake_pool, job.monitor)
	copies, copy = [], rv.cp_af_copy_path
	monkeypatch.setattr(rv, 'cp_af_copy_path', lambda *args, **kwargs: copies.append(args) or copy(*args, **kwargs))
	before, there = modes(other, part), sorted(os.listdir(target))
	code, out, err = restoring(job, tmp_path, capsys, *argv)
	assert code == rv.EXIT_COMMAND_FAILED and f'Not restoring into {target}: other users can write to {part}, and its disk takes no other mode now.' in err, (code, out, err)
	assert f'let that disk be written and run chmod go-w on {shlex.quote(part)} ' in err, err
	assert copies == [] and os.listdir(part) == [] and sorted(os.listdir(target)) == there and modes(other, part) == before, (copies, err)
	but = '' if form == 'the_whole_job' else f', but for {rv.RESTORE_MARKER_NAME}'
	again = KEPT if form == 'accept' else ''
	assert err.endswith(f'option), and move away what it holds, hidden names too{but}: others could write there until now. Then run the restore again{again}\n'), err
	# the way out, as printed: nothing is held there, and an accepted one is run again without --accept, one of the two ways the text names
	fake_pool.set_read_only(kept, False)
	os.chmod(part, mode & ~0o022)
	argv = tuple(arg for arg in argv if arg != '--accept')
	code, out, err = restoring(job, tmp_path, capsys, *argv)
	assert code == 0, (code, out, err)
	assert_restored('a_destination' if form == 'accept' else form, target)


@pytest.mark.parametrize('form', ['picked_up', 'accept'])
def test_a_disk_that_takes_no_mode_holding_copies_of_the_restore_ends_whole_as_its_text_says(form, job, tmp_path, capsys, fake_pool, monkeypatch):
	# FAILS at accept: the text said to run the restore again, and --accept again keeps the folder without what was moved away, exit 0. b, begun on and mounted
	# umask=000 since, says it took the chmod and shows 0777 still, holding copies of this restore's
	pool, a, b = two_disks_of_modes(job, fake_pool)
	argv, target = form_on(job, pool, (a, b), form)
	part = os.path.join(b, 'out', 'proj')
	os.mkdir(part)
	write_tree(part, {'a.txt': 'a-v0'})
	name_disks(target, a, b)
	os.chmod(part, 0o777)
	real = os.fchmod
	with monkeypatch.context() as stuck:
		stuck.setattr(os, 'fchmod', lambda fd, mode: None if os.path.realpath(f'/proc/self/fd/{fd}') == part else real(fd, mode))
		code, out, err = restoring(job, tmp_path, capsys, *argv)
	again = KEPT if form == 'accept' else ''
	assert code == rv.EXIT_COMMAND_FAILED and err.startswith(f'Not restoring into {target}: other users can write to {part},') and err.endswith(
		f'move away what it holds, hidden names too, but for {rv.RESTORE_MARKER_NAME}: others could write there until now. Then run the restore again{again}\n'), (code, out, err)
	# followed: the disk mounted with another umask, what it holds moved away, and the restore run without --accept
	os.chmod(part, 0o755)
	os.rename(os.path.join(part, 'a.txt'), tmp_path / 'aside.txt')
	code, out, err = restoring(job, tmp_path, capsys, *(arg for arg in argv if arg != '--accept'))
	assert code == 0, (code, out, err)
	assert_restored('a_destination', target)


@pytest.mark.parametrize('listed', ['first', 'last'])
@pytest.mark.usefixtures('root_records')
def test_a_whole_job_beside_a_read_only_disk_no_other_user_can_write_goes_on_with_its_one_warning(listed, job, tmp_path, capsys, fake_pool, monkeypatch):
	# pin beside the refusal above: a disk kept read-only at 0755 goes on as before, the whole job's own folder on it named once
	pool, a, b = two_disks_of_modes(job, fake_pool)
	argv, target = form_on(job, pool, (a, b), 'the_whole_job')
	kept = a if listed == 'first' else b
	os.chmod(kept, 0o755)
	fake_pool.set_read_only(kept)
	handles_read_only(monkeypatch, fake_pool, kept)
	union_of_folders(monkeypatch, fake_pool, job.monitor)
	code, out, err = restoring(job, tmp_path, capsys, *argv)
	assert code == 0 and err.count('WARNING') == 1 and f"'{kept}'" in err, (code, out, err)
	assert_restored('the_whole_job', target)


@pytest.mark.parametrize('run', ['a_first_run', 'picked_up'])
def test_a_restore_off_a_pool_writes_an_empty_list_of_disks(run, job, tmp_path, capsys, monkeypatch):
	# FAILS: no list, which reads as 0.56.2's once the folder is on a pool, every disk of it begun on
	v0_of(job)
	out = tmp_path / 'out'
	out.mkdir()
	target = str(out / 'proj')
	if run == 'picked_up':
		unfinished_at(job, target)
	def failing(*args, **kwargs):
		raise OSError(errno.EIO, os.strerror(errno.EIO))
	monkeypatch.setattr(rv, 'cp_af_copy_path', failing)
	code, _, err = command(tmp_path, capsys, 'restore', f'{job.monitor}/proj', str(out), '--version', '0')
	assert code != 0, err
	assert marker_record(target)['disks'] == []


def test_a_restore_begun_off_a_pool_asks_each_disk_once_its_folder_is_on_one(job, tmp_path, capsys, fake_pool, monkeypatch):
	# FAILS: restored, the marker having named no disks, which counted every disk as begun on: the newer file on the disk that never held it was replaced
	v0_of(job)
	dest = tmp_path / 'out'
	dest.mkdir()
	argv = (f'{job.monitor}/proj', str(dest), '--version', '0')
	target = os.path.join(os.path.realpath(dest), 'proj')
	stopped_at_the_first_copy(monkeypatch)
	code, out, err = command(tmp_path, capsys, 'restore', *argv)
	assert code == rv.EXIT_COMMAND_FAILED and marker_record(target)['disks'] == [], (code, out, err)
	# the folder made a pool of the disk with the restore's own copies and of a used one, holding a newer file
	os.rename(target, tmp_path / 'held')
	pool = ShownPool(fake_pool, str(dest), ['own', 'used'])
	own, used = pool.disks
	os.rename(tmp_path / 'held', os.path.join(own, 'proj'))
	# one copy there for sure: which of the restore's folders and files a run had made by its stop is the order its filesystem lists them in
	write_tree(os.path.join(own, 'proj'), {'a.txt': 'a-v0'})
	pool.hold(used, {'proj/a.txt': 'newer'})
	refusal = f'{{}}, what {target} is on a disk of its pool, holds something, and that disk was not in the pool, or failed, when this restore began: '
	code, out, err = command(tmp_path, capsys, 'restore', *argv)
	assert code == rv.EXIT_COMMAND_FAILED and refusal.format(os.path.join(used, 'proj')) in err, (code, out, err)
	with open(os.path.join(used, 'proj', 'a.txt'), encoding='utf-8') as file:
		assert file.read() == 'newer'
	os.rename(os.path.join(used, 'proj', 'a.txt'), tmp_path / 'newer.txt')
	pool.show()
	# the disk with the restore's own copies is refused once too, its way out leaving the marker
	code, out, err = command(tmp_path, capsys, 'restore', *argv)
	assert code == rv.EXIT_COMMAND_FAILED and refusal.format(os.path.join(own, 'proj')) in err and f'but for {rv.RESTORE_MARKER_NAME}, and run' in err, (code, out, err)
	for name in os.listdir(os.path.join(own, 'proj')):
		if name != rv.RESTORE_MARKER_NAME:
			os.rename(os.path.join(own, 'proj', name), tmp_path / f'aside-{name}')
	pool.show()
	code, out, err = command(tmp_path, capsys, 'restore', *argv)
	assert code == 0, (code, out, err)
	assert_restored('a_destination', target)


def test_the_marker_accept_writes_after_a_failed_sync_names_the_disks(job, tmp_path, capsys, fake_pool, monkeypatch):
	# FAILS where it is written without them: the next run would count every disk as begun on
	pool, a, b = two_disks_of_modes(job, fake_pool)
	argv, target = form_on(job, pool, (a, b), 'accept')
	name_disks(target, a)
	monkeypatch.setattr(rv, 'sync_restore', lambda *args, **kwargs: False)
	restoring(job, tmp_path, capsys, *argv)
	# written on the disk that holds it
	pool.show()
	assert sorted(marker_record(target)['disks']) == sorted([a, b]) and marker_record(target)['recopy'] == 'sync failed'


def test_the_block_kept_for_the_marker_lies_on_the_disk_that_holds_it(job, tmp_path, capsys, fake_pool, monkeypatch):
	# FAILS where it is made through the pool, which can put it on another disk: the marker is rewritten on the disk that holds it, which would have no block given back
	pool, a, b = two_disks_of_modes(job, fake_pool)
	argv, target = form_on(job, pool, (a, b), 'picked_up')
	kept, fallocate = [], os.posix_fallocate

	def allocating(fd, *args):
		kept.append(os.readlink(f'/proc/self/fd/{fd}'))
		return fallocate(fd, *args)
	monkeypatch.setattr(os, 'posix_fallocate', allocating)
	code, out, err = restoring(job, tmp_path, capsys, *argv)
	assert code == 0, (code, out, err)
	assert [os.path.dirname(path) for path in kept] == [os.path.join(a, 'out', 'proj')], (kept, target)


@pytest.mark.parametrize('form', ['a_destination', 'the_whole_job'])
def test_the_marker_keeps_the_name_of_a_disk_out_for_one_run(form, job, tmp_path, capsys, fake_pool, monkeypatch):
	# FAILS where a run names only the disks the pool lists: that disk's own copies are refused once it is back
	pool, a, b = two_disks_of_modes(job, fake_pool)
	argv, target = form_on(job, pool, (a, b), form)
	union_of_folders(monkeypatch, fake_pool, job.monitor)
	stopped_at_the_first_copy(monkeypatch)
	restoring(job, tmp_path, capsys, *argv)
	write_tree(os.path.join(b, 'out', 'proj') if form == 'a_destination' else b, {'held': 'a copy'})
	fake_pool.leave(pool.pool, b)
	stopped_at_the_first_copy(monkeypatch)
	restoring(job, tmp_path, capsys, *argv)
	assert sorted(marker_record(target)['disks']) == sorted([a, b])
	fake_pool.pools[pool.pool].append(b)
	code, out, err = restoring(job, tmp_path, capsys, *argv)
	assert code == 0, (code, out, err)


def test_a_first_runs_disk_that_fails_its_listing_is_not_named_as_begun_on(job, tmp_path, capsys, fake_pool, monkeypatch):
	# FAILS where it joins the list: the next run would take it for a disk the restore began on, whatever it holds
	pool, a, b = two_disks_of_modes(job, fake_pool)
	argv, target = form_on(job, pool, (a, b), 'the_whole_job')
	union_of_folders(monkeypatch, fake_pool, job.monitor, lands=lambda rel: [a])
	real = os.listdir
	def listdir(path='.'):
		if not isinstance(path, int) and os.fsdecode(path) == b:
			raise OSError(errno.EIO, os.strerror(errno.EIO), path)
		return real(path)
	monkeypatch.setattr(os, 'listdir', listdir)
	stopped_at_the_first_copy(monkeypatch)
	code, out, err = restoring(job, tmp_path, capsys, *argv)
	assert code == rv.EXIT_COMMAND_FAILED and marker_record(target)['disks'] == [a], (code, out, err)


@pytest.mark.parametrize('what', ['a_link', 'a_file'])
def test_a_link_or_a_file_at_a_pools_own_root_says_to_list_the_disk_by_its_real_path(what, job, tmp_path, capsys, fake_pool, monkeypatch):
	# the place there is the disk as the pool lists it: moving it away is no way out
	pool, a, b = two_disks_of_modes(job, fake_pool)
	argv, target = form_on(job, pool, (a, b), 'the_whole_job')
	listed = rv.open_restore_disks
	def opening(*args):
		disks = listed(*args)
		os.rename(b, f'{b}.away')
		if what == 'a_link':
			os.symlink(f'{b}.away', b)
		else:
			with open(b, 'w', encoding='utf-8'):
				pass
		return disks
	monkeypatch.setattr(rv, 'open_restore_disks', opening)
	code, out, err = restoring(job, tmp_path, capsys, *argv)
	assert code != 0, (code, out, err)
	assert 'restore into another folder, or list the disk by its real path, or mount the pool again, and run the restore again' in err, err
	assert 'move it away' not in err, err


@pytest.mark.parametrize('way', ['moved_off_it', 'taken_out'])
def test_a_disks_own_root_that_holds_something_is_said_to_be_moved_off_it_or_taken_out(way, job, tmp_path, capsys, fake_pool, monkeypatch):
	# FAILS: told to move it away there, which at a disk's own root, the whole disk, read as into a folder of that disk, is refused again
	pool, a, b = two_disks_of_modes(job, fake_pool)
	argv, target = form_on(job, pool, (a, b), 'the_whole_job')
	write_tree(b, {'mine.txt': 'mine'})
	code, out, err = restoring(job, tmp_path, capsys, *argv)
	assert code == rv.EXIT_COMMAND_FAILED and (f'{b}, what {target} is on a disk of its pool, holds something: not restoring over it. This run restored nothing: restore '
		"into another folder, or move what it holds off that disk, or take the disk out of the pool's list, and run the restore again\n") in err, (code, out, err)
	if way == 'moved_off_it':
		os.unlink(os.path.join(b, 'mine.txt'))
	else:
		fake_pool.leave(pool.pool, b)
	code, out, err = restoring(job, tmp_path, capsys, *argv)
	assert code == 0, (code, out, err)
	assert_restored('the_whole_job', target)


def test_the_way_out_of_another_users_mount_above_a_part_names_the_mount_point(job, tmp_path, capsys, fake_pool, monkeypatch):
	# mounted after the look at the way to the target, over a folder above the part: the part itself is no mount point to unmount
	pool, a, b = two_disks_of_modes(job, fake_pool)
	argv, target = form_on(job, pool, (a, b), 'picked_up')
	point, part = os.path.join(b, 'out'), os.path.join(b, 'out', 'proj')
	os.makedirs(part)
	listed = rv.open_restore_disks
	def opening(*args):
		disks = listed(*args)
		served_by(fake_pool, point, 1234)
		return disks
	monkeypatch.setattr(rv, 'open_restore_disks', opening)
	code, out, err = restoring(job, tmp_path, capsys, *argv)
	assert code != 0 and f'unmount {point} and run the restore again' in err, (code, out, err)


def mounted_on_a_folder_of_the_pool(what, job, fake_pool):
	'''two_disks_of_modes() with a disk, or a second pool, mounted over the folder out of the pool, and a restore into it: (the disks, its arguments, its target).'''
	pool, a, b = two_disks_of_modes(job, fake_pool)
	argv, target = form_on(job, pool, (a, b), 'a_destination')
	if what == 'a_disk':
		fake_pool.add_mount(os.path.dirname(target))
	else:
		fake_pool.add(os.path.dirname(target), ['c'])
	return a, b, argv, target


@pytest.mark.parametrize('what', ['a_disk', 'a_pool'])
def test_a_pool_under_what_is_mounted_on_one_of_its_folders_is_asked(what, job, tmp_path, capsys, fake_pool):
	# FAILS: restored. Who can write in the folder holding out on a disk of the outer pool can rename out, and the mount goes with it
	a, b, argv, target = mounted_on_a_folder_of_the_pool(what, job, fake_pool)
	os.chmod(b, 0o777)
	try:
		code, out, err = restoring(job, tmp_path, capsys, *argv)
	finally:
		os.chmod(b, 0o755)
	assert code != 0 and f'another user can change {b};' in err, (code, out, err)
	assert not os.path.lexists(target)


@pytest.mark.parametrize('what', ['a_disk', 'a_pool'])
def test_the_covered_folder_alone_open_to_others_goes_on(what, job, tmp_path, capsys, fake_pool):
	# pin beside the refusal above: what the mount covers is not on the way
	a, b, argv, target = mounted_on_a_folder_of_the_pool(what, job, fake_pool)
	covered = os.path.join(b, 'out')
	os.makedirs(covered, exist_ok=True)
	os.chmod(covered, 0o777)
	code, out, err = restoring(job, tmp_path, capsys, *argv)
	assert code == 0, (code, out, err)
	assert_restored('a_destination', target)


@pytest.mark.parametrize('root', ['a_disk', 'a_pool'])
def test_the_walk_up_the_mounts_ends_at_the_root(root, tmp_path, fake_pool):
	# off any pool it ends with nothing asked; with a pool mounted at / that pool is asked, once: its branch, open to others, is what both calls name
	branch = tmp_path / 'branch'
	branch.mkdir()
	found = None
	if root == 'a_pool':
		fake_pool.ROOT_LINE = '22 1 0:50 / / rw - fuse.mergerfs pool rw\n'
		fake_pool.pools['/'] = [str(branch)]
		fake_pool.write()
		branch.chmod(0o777)
		found = str(branch)
	assert rv.unsafe_folder_on_disks('/', str(tmp_path / 'not_there')) == found
	assert rv.unsafe_folder_on_disks(str(tmp_path), str(tmp_path / 'not_there')) == found


@pytest.mark.parametrize('ended', ['it_stops', 'it_is_killed'])
def test_a_disk_added_while_it_runs_is_refused_and_goes_on_once_its_part_is_moved_away(ended, job, tmp_path, capsys, fake_pool, monkeypatch, other_filesystem):
	# a disk added to the pool while the restore copies, a copy landing on it, was never asked: it is not named, so the run again refuses it once. That costs no copying: a
	# restore that a look stopped for it put nothing in place there (fails on a draft of round 0.56.4, which recorded a failed sync), and after a kill everything is copied again anyway
	pool, a, b = two_disks_of_modes(job, fake_pool)
	argv, target = form_on(job, pool, (a, b), 'a_destination')
	owners, clone = union_of_folders(monkeypatch, fake_pool, job.monitor, lands=lambda rel: [a])
	# a disk on a filesystem of its own, as a disk is
	c = os.path.join(os.path.realpath(other_filesystem), 'c')
	fake_pool.add_mount(c)
	part = os.path.join(c, 'out', 'proj')
	copy, joined = rv.cp_af_copy_path, []
	def copied(*args, **kwargs):
		if not joined:
			joined.append(True)
			fake_pool.pools[pool.pool].append(c)
			os.makedirs(part, 0o700)
			write_tree(part, {'a.txt': 'a-v0'})
			if ended == 'it_is_killed':
				os._exit(77)
		return copy(*args, **kwargs)
	monkeypatch.setattr(rv, 'cp_af_copy_path', copied)
	if ended == 'it_stops':
		code, out, err = restoring(job, tmp_path, capsys, *argv)
		assert code == rv.EXIT_COMMAND_FAILED and 'recopy' not in marker_record(target), (code, out, err)
	else:
		child = os.fork()
		if not child:
			status = 1
			try:
				status = restoring(job, tmp_path, capsys, *argv)[0]
			finally:
				os._exit(status)
		assert os.waitstatus_to_exitcode(os.waitpid(child, 0)[1]) == 77
		# what the child did to the stand-in pool's list is its own
		joined.append(True)
		fake_pool.pools[pool.pool].append(c)
		assert marker_record(target)['unsynced']
		os.makedirs(part, 0o700, exist_ok=True)
		write_tree(part, {'a.txt': 'a-v0'})
	assert sorted(marker_record(target)['disks']) == sorted([a, b])
	code, out, err = restoring(job, tmp_path, capsys, *argv)
	assert code == rv.EXIT_COMMAND_FAILED and f'{part}, what {target} is on a disk of its pool, holds something, and that disk was not in the pool' in err, (code, out, err)
	# moved away there, on its own disk
	os.rename(part, os.path.join(c, 'aside'))
	code, out, err = restoring(job, tmp_path, capsys, *argv)
	assert code == 0, (code, out, err)
	assert marker_record_gone(target)


def marker_record_gone(target):
	return not os.path.lexists(os.path.join(target, rv.RESTORE_MARKER_NAME))


def shown_as_uid_1234(monkeypatch, part):
	'''From now on the folder at part, asked of its open fd, belongs to uid 1234: the test's user can give a folder to no other.'''
	fstat = os.fstat
	def looking(fd):
		st = fstat(fd)
		if not stat.S_ISDIR(st.st_mode) or os.readlink(f'/proc/self/fd/{fd}') != part:
			return st
		fields, named = st.__reduce__()[1]
		return os.stat_result((*fields[:4], 1234, 1234, *fields[6:]), named)
	monkeypatch.setattr(os, 'fstat', looking)


@pytest.mark.parametrize('way', ['accept', 'without_accept'])
def test_each_way_of_running_a_refused_accept_again_does_what_the_text_says_of_it(way, job, tmp_path, capsys, fake_pool, monkeypatch):
	# FAILS: told to run it again without --accept alone, which writes the version's file over one changed there since, saying nothing of that. The folder holds a
	# file changed since the unfinished restore; a disk that restore did not begin on holds a copy of sub/b.txt, as a disk added to the pool since would
	pool, a, b = two_disks_of_modes(job, fake_pool)
	argv, target = form_on(job, pool, (a, b), 'accept')
	name_disks(target, a)
	part = os.path.join(b, 'out', 'proj')
	os.mkdir(part, 0o700)
	write_tree(part, {'sub/b.txt': 'b-v0'})
	write_tree(target, {'a.txt': 'changed since', 'sub/b.txt': 'b-v0'})
	union_of_folders(monkeypatch, fake_pool, job.monitor)
	code, out, err = restoring(job, tmp_path, capsys, *argv)
	assert code == rv.EXIT_COMMAND_FAILED and f'or move what it holds away there and run the restore again{KEPT}\n' in err, (code, out, err)
	# followed: moved away on its own disk, and gone from what the pool shows
	os.rename(os.path.join(part, 'sub'), tmp_path / 'aside')
	shutil.rmtree(os.path.join(target, 'sub'))
	if way == 'without_accept':
		argv = tuple(arg for arg in argv if arg != '--accept')
	code, out, err = restoring(job, tmp_path, capsys, *argv)
	assert code == 0, (code, out, err)
	with open(os.path.join(target, 'a.txt'), encoding='utf-8') as file:
		assert file.read() == ('changed since' if way == 'accept' else 'a-v0')
	assert os.path.lexists(os.path.join(target, 'sub', 'b.txt')) == (way == 'without_accept')


@pytest.mark.parametrize('again', ['run_again', 'accept'])
@pytest.mark.parametrize('form', ['a_destination', 'the_whole_job'])
def test_a_joined_disks_part_of_another_users_with_the_marker_is_given_to_root_and_emptied_but_for_it(form, again, job, tmp_path, capsys, fake_pool, monkeypatch):
	# FAILS: told, at a disk's own root, to move what it holds, hidden names too, off it, and below it to move it away there: either takes the marker, so no run
	# could pick the restore up. The disk joined while the restore copied, its folder another user's, and 0.56.3's stop wrote the marker anew on it
	pool, a, b = two_disks_of_modes(job, fake_pool)
	argv, target = form_on(job, pool, (a, b), form)
	union_of_folders(monkeypatch, fake_pool, job.monitor, lands=lambda rel: [a])
	c = os.path.join(os.path.realpath(tmp_path), 'disks', 'c')
	fake_pool.add_mount(c)
	part = c if form == 'the_whole_job' else os.path.join(c, 'out', 'proj')
	def joins():
		fake_pool.pools[pool.pool].append(c)
		os.makedirs(part, 0o755, exist_ok=True)
		os.chmod(part, 0o755)
		write_tree(part, {'mine.txt': 'mine', '.mine': 'hidden'})
	stopped_at_the_first_copy(monkeypatch, joins)
	code, out, err = restoring(job, tmp_path, capsys, *argv)
	assert code == rv.EXIT_COMMAND_FAILED and 'run the same restore again to pick it up' in err, (code, out, err)
	# the marker as 0.56.3's stop wrote it anew, where the pool put it: on the disk that joined (on a real pool the only copy; the stand-in keeps one in its view)
	shutil.copy2(os.path.join(target, rv.RESTORE_MARKER_NAME), part)
	more = ['--accept'] if again == 'accept' else []
	with monkeypatch.context() as patched:
		shown_as_uid_1234(patched, part)
		code, out, err = restoring(job, tmp_path, capsys, *argv, *more)
	way = 'off that disk' if form == 'the_whole_job' else 'away there'
	assert code == rv.EXIT_COMMAND_FAILED and (f'{part}, what {target} is on a disk of its pool, belongs to uid 1234: not restoring into it. This run restored nothing: '
		f'restore into another folder, or give that folder to uid {os.geteuid()} (chown), close it (chmod 700), then move what it holds, hidden names too, but for '
		f'{rv.RESTORE_MARKER_NAME}, {way} and run the restore again{KEPT if again == "accept" else ""}\n') in err, (code, out, err)
	# followed: the folder given to root (the stand-in ends), closed, and all it holds but the marker moved away
	os.chmod(part, 0o700)
	aside = tmp_path / 'aside'
	aside.mkdir()
	for name in os.listdir(part):
		if name != rv.RESTORE_MARKER_NAME:
			os.rename(os.path.join(part, name), aside / name)
	code, out, err = restoring(job, tmp_path, capsys, *argv, *more)
	assert code == 0, (code, out, err)
	if again == 'run_again':
		assert_restored(form, target)
	assert marker_record_gone(target)


@pytest.mark.parametrize('again', ['run_again', 'accept'])
@pytest.mark.parametrize('copies', [False, True], ids=['the_marker_alone', 'copies_beside_it'])
@pytest.mark.parametrize('form', ['a_destination', 'the_whole_job'])
def test_a_disk_added_while_it_copied_with_the_marker_written_on_it_goes_on(form, copies, again, job, tmp_path, capsys, fake_pool, monkeypatch):
	# FAILS [the_marker_alone]: refused, and the text's way out, what the disk holds moved away, takes the marker, so no run can finish it. [copies_beside_it]
	# FAILS: the text does not except the marker. The disk is on the filesystem of the others, so the stop's sync succeeds and --accept is not refused for that
	pool, a, b = two_disks_of_modes(job, fake_pool)
	argv, target = form_on(job, pool, (a, b), form)
	union_of_folders(monkeypatch, fake_pool, job.monitor, lands=lambda rel: [a])
	c = os.path.join(os.path.realpath(tmp_path), 'disks', 'c')
	fake_pool.add_mount(c)
	part = c if form == 'the_whole_job' else os.path.join(c, 'out', 'proj')
	def joins():
		fake_pool.pools[pool.pool].append(c)
		os.makedirs(part, 0o700, exist_ok=True)
		os.chmod(part, 0o700)
		if form == 'the_whole_job':
			# a disk just made has one at its root
			os.mkdir(os.path.join(part, 'lost+found'), 0o700)
		if copies:
			write_tree(part, {'a.txt': 'a-v0'})
	stopped_at_the_first_copy(monkeypatch, joins)
	code, out, err = restoring(job, tmp_path, capsys, *argv)
	assert code == rv.EXIT_COMMAND_FAILED and 'run the same restore again to pick it up' in err, (code, out, err)
	assert sorted(marker_record(target)['disks']) == sorted([a, b])
	# the marker as 0.56.3's stop wrote it anew, where the pool put it: on the disk that joined (on a real pool the only copy; the stand-in keeps one in its view)
	shutil.copy2(os.path.join(target, rv.RESTORE_MARKER_NAME), part)
	more = ['--accept'] if again == 'accept' else []
	code, out, err = restoring(job, tmp_path, capsys, *argv, *more)
	if copies:
		way = 'off that disk' if form == 'the_whole_job' else 'away there'
		assert code == rv.EXIT_COMMAND_FAILED and (f'{part}, what {target} is on a disk of its pool, holds something, and that disk was not in the pool, or failed, when '
			f'this restore began: not restoring over it. This run restored nothing: restore into another folder, or move what it holds {way}, but for '
			f'{rv.RESTORE_MARKER_NAME}, and run the restore again{KEPT if again == "accept" else ""}\n') in err, (code, out, err)
		os.rename(os.path.join(part, 'a.txt'), tmp_path / 'aside.txt')
		# as printed: an accepted one is run again without --accept, which copies what was moved away
		code, out, err = restoring(job, tmp_path, capsys, *argv)
	assert code == 0, (code, out, err)
	if again == 'run_again' or copies:
		assert_restored(form, target)
	assert marker_record_gone(target)


@pytest.mark.parametrize('differs', ['job', 'path', 'version'])
def test_the_marker_of_another_restore_alone_on_a_disk_not_begun_on_is_something_it_holds(differs, job, tmp_path, capsys, fake_pool, monkeypatch):
	# pin beside the above: a disk with another restore's marker alone is refused as any that holds something, and nothing in it is excepted
	pool, a, b = two_disks_of_modes(job, fake_pool)
	argv, target = form_on(job, pool, (a, b), 'picked_up')
	name_disks(target, a)
	part = os.path.join(b, 'out', 'proj')
	os.mkdir(part, 0o700)
	with open(os.path.join(part, rv.RESTORE_MARKER_NAME), 'w', encoding='ascii') as file:
		json.dump(dict(marker_record(target), **{differs: 'another'}), file)
	code, out, err = restoring(job, tmp_path, capsys, *argv)
	assert code == rv.EXIT_COMMAND_FAILED and (f'{part}, what {target} is on a disk of its pool, holds something, and that disk was not in the pool, or failed, when this '
		'restore began: not restoring over it. This run restored nothing: restore into another folder, or move what it holds away there and run the restore '
		'again\n') in err, (code, out, err)
	assert os.listdir(part) == [rv.RESTORE_MARKER_NAME]


def keeps_0755(monkeypatch, disk):
	'''disk shows its folders 0755 whatever is asked of it, and says it took the mode (NTFS or exFAT mounted umask=022).'''
	mkdir, fchmod, chmod = os.mkdir, os.fchmod, os.chmod
	def on(path):
		real = os.path.realpath(path)
		return real == disk or real.startswith(disk + '/')
	def making(path, mode=0o777, **kwargs):
		mkdir(path, mode, **kwargs)
		if on(path):
			chmod(path, 0o755)
	monkeypatch.setattr(os, 'mkdir', making)
	monkeypatch.setattr(os, 'fchmod', lambda fd, mode: None if on(f'/proc/self/fd/{fd}') else fchmod(fd, mode))
	monkeypatch.setattr(os, 'chmod', lambda path, mode, **kwargs: None if on(f'/proc/self/fd/{path}' if isinstance(path, int) else path) else chmod(path, mode, **kwargs))


@pytest.mark.parametrize('shows', ['the_first_disk', 'the_last_disk'])
@pytest.mark.parametrize('form', ['a_destination', 'the_whole_job'])
def test_a_restore_killed_before_any_of_its_changes_beside_a_disk_that_keeps_0755_goes_on(form, shows, job, tmp_path, capsys, fake_pool, monkeypatch):
	# pin: a child is ended before each change in turn, then the restore is run again, on a pool with a disk that shows one mode
	pool, a, b = two_disks_of_modes(job, fake_pool)
	argv, target = form_on(job, pool, (a, b), form)
	keeps_0755(monkeypatch, a if shows == 'the_first_disk' else b)
	union_of_folders(monkeypatch, fake_pool, job.monitor)
	left = [0]
	def ending(call):
		def change(*args, **kwargs):
			if left[0]:
				left[0] -= 1
				if not left[0]:
					os._exit(77)
			return call(*args, **kwargs)
		return change
	for name in ('mkdir', 'rmdir', 'fchmod', 'chmod', 'chown', 'utime', 'setxattr', 'rename', 'replace', 'unlink', 'symlink', 'link'):
		monkeypatch.setattr(os, name, ending(getattr(os, name)))
	def reset():
		if form == 'the_whole_job':
			for disk in (pool.pool, a, b):
				emptied(disk)
				os.chmod(disk, 0o755)
		else:
			for disk in (pool.pool, a, b):
				shutil.rmtree(os.path.join(disk, 'out', 'proj'), ignore_errors=True)
	reset()
	steps, refusals = 0, []
	while True:
		steps += 1
		child = os.fork()
		if not child:
			left[0] = steps
			status = 1
			try:
				status = restoring(job, tmp_path, capsys, *argv)[0]
			finally:
				os._exit(status)
		status = os.waitstatus_to_exitcode(os.waitpid(child, 0)[1])
		if status != 77:
			assert status == 0, (steps, status)
			break
		code, out, err = restoring(job, tmp_path, capsys, *argv)
		# killed once the folder was made and before its marker, or once the marker was removed: refused as off a pool
		if not (code == 0 or 'already exists' in err or 'only into an empty folder' in err):
			refusals.append((steps, err))
		reset()
	assert steps > 10 and not refusals, (steps, refusals[:2])


@pytest.mark.parametrize('how', ['read_only', 'one_mode'])
def test_the_claim_beside_a_first_disk_that_keeps_0755_takes_the_part_on_the_second(how, tmp_path, monkeypatch):
	# FAILS: refused. claim_parts() of a run picked up: the first listed disk is read-only or takes no mode, the second's part, made by the pool with the mode it
	# shows, holds a copy
	target, one, two = (os.path.join(os.path.realpath(tmp_path), name, 'proj') for name in ('pool', 'one', 'two'))
	for folder in (target, one, two):
		os.makedirs(folder)
		os.chmod(folder, 0o755)
	write_tree(two, {'a.txt': 'a-v0'})
	fchmod = os.fchmod
	def changing(fd, mode):
		if os.path.realpath(f'/proc/self/fd/{fd}') == one:
			if how == 'read_only':
				raise OSError(errno.EROFS, os.strerror(errno.EROFS))
			return
		fchmod(fd, mode)
	monkeypatch.setattr(os, 'fchmod', changing)
	held = tuple((os.path.dirname(part), part) for part in (one, two))
	report = rv.RestoreReport()
	report.disks = [branch for branch, _ in held]
	lock = os.open(target, os.O_RDONLY | os.O_DIRECTORY)
	try:
		rv.claim_parts(target, lock, SimpleNamespace(held=held, pool=os.path.dirname(target), found={}), True, report)
	finally:
		os.close(lock)
	assert modes(two) == [0o700]


def stopped_at_the_first_copy(monkeypatch, before=lambda: None, below=''):
	'''
	The next restore is stopped by a signal once its first copy to a path below below (any, when empty) was started, before() run first; no later one is,
	once the returned call is made.
	'''
	copy, stop = rv.cp_af_copy_path, [True]
	def copied(source, dest, *args, **kwargs):
		now = stop and dest.startswith(below)
		if now:
			before()
		done = copy(source, dest, *args, **kwargs)
		if now:
			stop.clear()
			rv.RESTORE_STOP.set()
		return done
	monkeypatch.setattr(rv, 'cp_af_copy_path', copied)
	return stop.clear


@pytest.mark.parametrize('again', ['run_again', 'accept'])
@pytest.mark.parametrize('marker', ['naming_its_disks', 'of_0562'])
@pytest.mark.parametrize('form', ['a_destination', 'the_whole_job'])
@pytest.mark.parametrize('shows', ['no_disk', 'the_first_disk', 'the_last_disk'])
def test_a_sound_restore_stopped_goes_on_beside_a_disk_that_keeps_0755(shows, form, marker, again, job, tmp_path, capsys, fake_pool, monkeypatch):
	# FAILS where a disk keeps 0755: refused, the other disk's part made with the mode the pool showed and closed by the claim
	pool, a, b = two_disks_of_modes(job, fake_pool)
	argv, target = form_on(job, pool, (a, b), form)
	made_on, copied_to = (b, a) if shows == 'the_last_disk' else (a, b)
	if shows != 'no_disk':
		keeps_0755(monkeypatch, made_on)
	place = 'out/proj' if form == 'a_destination' else 'proj'
	_, clone = union_of_folders(monkeypatch, fake_pool, job.monitor, lands=lambda rel: [made_on])
	def lands():
		clone(copied_to, place)
		write_tree(os.path.join(copied_to, place), {'a.txt': 'a-v0'})
	# at the first copy below proj, once the pool has that folder: a listing that gives keep.txt first copies it before proj is made
	stopped_at_the_first_copy(monkeypatch, lands, os.path.join(pool.pool, place, ''))
	code, out, err = restoring(job, tmp_path, capsys, *argv)
	assert code == rv.EXIT_COMMAND_FAILED and 'run the same restore again to pick it up' in err, (code, out, err)
	assert sorted(marker_record(target)['disks']) == sorted([a, b])
	if marker == 'of_0562':
		record = marker_record(target)
		del record['disks']
		with open(os.path.join(target, rv.RESTORE_MARKER_NAME), 'w', encoding='ascii') as file:
			json.dump(record, file)
	code, out, err = restoring(job, tmp_path, capsys, *argv, *(['--accept'] if again == 'accept' else []))
	assert code == 0, (code, out, err)


@pytest.mark.parametrize('again', ['run_again', 'accept'])
@pytest.mark.parametrize('mode', [0o755, 0o700, 0o777])
@pytest.mark.parametrize('out_by', ['taken_out_of_the_list', 'its_folder_gone', 'dead'])
@pytest.mark.parametrize('form', ['a_destination', 'the_whole_job'])
@pytest.mark.parametrize('pool_of', ['two_alike', 'the_first_keeps_0755'])
def test_a_disk_back_with_its_old_tree_is_refused_until_its_things_are_moved_away(pool_of, form, out_by, mode, again, job, tmp_path, capsys, fake_pool, monkeypatch):
	# FAILS at 0700, and on a mixed pool: taken, the folder a link on that disk leads to given the version's mode. Disk b is out while the restore runs and is
	# stopped, and is back before the run again with a newer file and another user's link (the part this user's, as after the chown the refusal asks for)
	pool, a, b = two_disks_of_modes(job, fake_pool)
	argv, target = form_on(job, pool, (a, b), form)
	place = 'out/proj' if form == 'a_destination' else ''
	inner = 'sub' if form == 'a_destination' else 'proj'
	if pool_of == 'the_first_keeps_0755':
		keeps_0755(monkeypatch, a)
	union_of_folders(monkeypatch, fake_pool, job.monitor, lands=lambda rel: [a])
	away, dead = b + '.away', [False]
	if out_by == 'taken_out_of_the_list':
		fake_pool.leave(pool.pool, b)
	elif out_by == 'its_folder_gone':
		os.rename(b, away)
	else:
		dead[0] = True
		def failing(real):
			def call(path, *args, **kwargs):
				if dead[0] and not isinstance(path, int) and (os.fsdecode(path) == b or os.fsdecode(path).startswith(b + '/')):
					raise OSError(errno.EIO, os.strerror(errno.EIO), path)
				return real(path, *args, **kwargs)
			return call
		for name in ('open', 'lstat', 'stat', 'listdir'):
			monkeypatch.setattr(os, name, failing(getattr(os, name)))
	no_more_stops = stopped_at_the_first_copy(monkeypatch)
	code, out, err = restoring(job, tmp_path, capsys, *argv)
	assert code == rv.EXIT_COMMAND_FAILED and os.path.lexists(os.path.join(target, rv.RESTORE_MARKER_NAME)), (code, out, err)
	no_more_stops()
	if out_by == 'taken_out_of_the_list':
		fake_pool.pools[pool.pool].append(b)
	elif out_by == 'its_folder_gone':
		os.rename(away, b)
	dead[0] = False
	part = os.path.normpath(os.path.join(b, place))
	os.makedirs(part, exist_ok=True)
	outside = tmp_path / 'outside'
	outside.mkdir()
	os.chmod(outside, 0o755)
	os.symlink(outside, os.path.join(part, inner))
	write_tree(part, {'mine.txt': 'newer than the backup'})
	os.chmod(part, mode)
	before, names = modes(part, outside), sorted(os.listdir(part))
	code, out, err = restoring(job, tmp_path, capsys, *argv, *(['--accept'] if again == 'accept' else []))
	# --accept after a dead disk is refused by the older rule: that run's sync failed, so everything is to be copied again
	text = 'copies everything again' if again == 'accept' and out_by == 'dead' else 'holds something, and that disk was not in the pool, or failed, when this restore began'
	assert code != 0 and text in err, (code, out, err)
	assert modes(part, outside) == before and sorted(os.listdir(part)) == names
	for name in names:
		# out of the restore's folder: at a disk's own root, off that folder altogether
		os.rename(os.path.join(part, name), str(tmp_path / f'aside-{name}'))
	code, out, err = restoring(job, tmp_path, capsys, *argv)
	assert code == 0, (code, out, err)


@pytest.mark.parametrize('where', ['in the pool', 'under a disk of the pool'])
def test_in_place_onto_a_pool_with_something_mounted_inside_the_folder_is_refused_before_the_move(where, job, tmp_path, capsys, fake_pool, monkeypatch):
	# FAILS on a draft of round 0.56.4: a disk mounted inside the folder, as the pool shows it or below its place on a disk, moves aside with the folder, and the restore says done.
	# Now the mount is named and nothing is moved
	a, b, target = in_place_on_the_pool(job, fake_pool)
	point = fake_pool.add_mount(os.path.join(target if where == 'in the pool' else os.path.join(b, 'proj'), 'inner'))
	with monkeypatch.context() as patched:
		_, through = recording_renames(patched, job.monitor, [a, b], through='one disk')
		code, out, err = in_place(job, tmp_path, capsys)
	assert (code, out) == (rv.EXIT_COMMAND_FAILED, ''), err
	assert err == (f'Not restoring in place: {point} is mounted inside {target}, and would be moved aside with it. Nothing was moved: restore into a folder instead '
		f'(give a destination in place of --in-place), or, where {rv.FSTAB_PATH} does not name that mount, unmount it and run the restore again\n')
	assert through == [] and moved_aside(target) == []
