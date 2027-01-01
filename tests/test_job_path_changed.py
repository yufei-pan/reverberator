'''
A job whose path was edited. A version holds places below the job's path, and its change list names whole paths, so the same words of a path mean other files
in the versions made before the edit than in those made after it. Each change list names, in its header, the path its job went by: history reads the version by it
and says which it was, and a restore says whose files it hands out. A list of a release before 0.56.5 names none, and is read as that release read it.
'''
import errno
import importlib.util
import json
import os
import random
import re
import shlex
import shutil
import subprocess
import sys

import pytest

import reverberator as rv
from tests import harness
from tests.conftest import REAL_LIBC_SYNCFS, syncfs_stand_in, with_the_real_syncfs
from tests.crash_batches import attempt_events
from tests.harness import dated_by_their_folders, as_an_older_release_wrote, CHANGE_LIST_COLUMNS as COLUMNS, relist, run_backup, seed_monitor, write_committed_version, write_rule
from tests.test_history import history, versions, write
from tests.test_restore import destination, restore, Terminal, tree
from tests.vault_oracle import check_vault, snapshot_tree
from tests.test_r_scan import root_records  # noqa: F401 (a fixture)

pytestmark = pytest.mark.unit

# the job's path as its first versions were made, and the one its row was edited to, both below the top folder these tests work in
CHANGES = {'down': ('', 'data'), 'up': ('data', ''), 'down_three_levels': ('', 'data/x/y'), 'up_three_levels': ('data/x/y', ''), 'beside': ('data', 'other')}
UNTOLD = 'what changed, if anything, cannot be told: its change list names the files under another path'
UNTOLD_EMPTY = 'what changed, if anything, cannot be told: its change list is empty, or cannot be read'


@pytest.fixture(autouse=True)
def _fast(poll_fast):
	return poll_fast


def on(job, rel):
	'''The job with the folder at rel of its monitored one as its path.'''
	return job._replace(monitor=os.path.join(job.monitor, rel) if rel else job.monitor)


def by_two_paths(job, change):
	'''
	The job by its old path and by its new one, with a folder sub in each: V0 and V1 are made by the old path, V2 and V3 by the new one. V1 and V3 change the
	file a of both folders, V1 a file beside the old one's sub too; V2, the first by the new path, finds the new folder's files in the place of the old one's.
	'''
	old, new = (on(job, rel) for rel in CHANGES[change])
	seed_monitor(old, {'sub/a': 'old 0', 'sub/of_old': 'o', 'beside': 'b'})
	seed_monitor(new, {'sub/a': 'new 0', 'sub/of_new': 'n'})
	# the two folders differ in their times too, whatever the clock's step is
	os.utime(f'{old.monitor}/sub', ns=(10 ** 18, 10 ** 18))
	run_backup(old)
	write(old, 'beside', 'b, longer')
	for number, by in ((1, old), (2, new), (3, new)):
		if number != 2:
			write(old, 'sub/a', f'old {number}' + ', longer' * number)
			write(new, 'sub/a', f'new {number}' + ', longer' * number)
		run_backup(by)
	write_rule(new)
	return old, new


def by_the_root_folder(job, now):
	'''
	The job by / and by the folder data of the tests' top one, its first version by the other than now ('root' or 'data'), its second by now. Written, not backed
	up, as / is this machine's own. Both hold a file sub/a: that of /, and that of data. Returns the job by its old path and by its new one.
	'''
	low = on(job, 'data')
	root, place = job._replace(monitor='/'), low.monitor.strip('/')
	trees = {root: {'sub/a': 'of /', f'{place}/sub/a': 'of data'}, low: {'sub/a': 'of data'}}
	old, new = (low, root) if now == 'root' else (root, low)
	for number, by in enumerate((old, new)):
		write_committed_version(by, number, trees[by], f'2021-01-0{number + 1}_00-00-00_-0800', rows=[('sub/a', 'modify', None)] if number else [])
		relist(versions(job)[-1].change_list, lambda first, rest: b'path under ' + json.dumps(by.monitor).encode() + COLUMNS + rest)
	write_rule(new)
	return old, new


def told(out):
	'''What history printed: {version number: (its line past the time, the changed paths under it, sorted)}.'''
	found = {}
	for line in out.splitlines()[1:]:
		if line.startswith('    '):
			found[number][1].append(line.strip())
		else:
			number = int(re.match(r'V(\d+)  ', line)[1])
			found[number] = (line.split('  ', 2)[2], [])
	return {number: (line, sorted(paths)) for number, (line, paths) in found.items()}


def labels(job, rel, folder=True):
	'''{version number: what it was called then, None where it is what it is called now} of the history of rel.'''
	return {row.version.number: row.made_as for row in rv.path_history(job.job_vault, versions(job), job.monitor, rel, folder)}


def paths_named(job):
	'''The names of the job's path that each version's change list gives, oldest first.'''
	return [rv.made_under(job.job_vault, version, rv.vault_reading(job.job_vault)) for version in versions(job)]


def whose_files(number, old, new, command='', rel='sub', in_place=''):
	'''The line a restore of rel from version number, made by the path of old, says to the job that goes by new; command: how to get the files of the path typed, in_place: where that would put them in place.'''
	return (f'V{number} was made while the job went by {old.monitor}: restoring its {os.path.join(old.monitor, rel)}' + (f'; its {os.path.join(new.monitor, rel)} is {command}' if command else '')
		+ (f', into a folder (in place that would go to {in_place})' if in_place else '') + '\n')


def command_for(job, old, new, rel='sub'):
	'''The command a restore's line names for new's rel in a version made by the path of old; none where that lies outside the version.'''
	place = os.path.relpath(os.path.join(new.monitor, rel), old.monitor)
	return '' if place.startswith('..') else f'--job {job.job_name} {place}'


# ---- the header

def test_every_change_list_names_the_path_its_job_went_by(job):
	# FAILS on 0.56.4: the first cell is `path` alone. A first version's list too, which holds no row. The bytes are the format, which other releases read
	seed_monitor(job, {'a': 'a'})
	run_backup(job)
	write(job, 'a', 'a, longer')
	run_backup(job)
	for version, rows in zip(versions(job), (0, 1), strict=True):
		with open(version.change_list, 'rb') as f:
			assert f.readline() == b'path under "' + os.fsencode(job.monitor) + b'"' + COLUMNS
			assert len(f.readlines()) == rows
	assert paths_named(job) == [[job.monitor]] * 2
	# where the path leads elsewhere, through a link, the line names that too, after the one the rows lie below
	link = f'{job.root}/link'
	os.symlink(job.monitor, link)
	write(job, 'a', 'a, longer still')
	run_backup(job._replace(monitor=link))
	with open(versions(job)[-1].change_list, 'rb') as f:
		assert f.readline() == b'path under "' + os.fsencode(link) + b'", "' + os.fsencode(job.monitor) + b'"' + COLUMNS
		assert f.readline().startswith(os.fsencode(link) + b'/a\0')


@pytest.mark.parametrize('parts', [False, True])
@pytest.mark.parametrize('linked', [False, True], ids=['its_folder', 'a_link_to_it'])
@pytest.mark.parametrize('name', ['new\nline', 'a<LF>b', 'a<sep>b', 'a</sep/>b</LF/>', 'a\tb', ' blank at both ends ', '"quoted\\u003c\\', 'path under "x"', '#', os.fsdecode(b'bad\xff'),
	'é ☃ 😀', os.fsdecode('😀'.encode() + b'\xff'), 'a\u0085b\u2028c', '\\ud83d'])
def test_any_name_of_the_jobs_folder_is_named_exactly(name, linked, parts, job, monkeypatch):
	# FAILS on 0.56.4: no path is named. In parts: tsvz checks the header it is given against the first line for each part after the first, and a name it writes otherwise than given would fail every backup
	# a_link_to_it: the line names two paths, the link and the folder it leads to, each with the name
	if parts:
		monkeypatch.setattr(rv, 'MANIFEST_BATCH_SIZE', 2)
	made = on(job, name)
	seed_monitor(made, {f'f{number}': 'f' for number in range(5)})
	names = [made.monitor]
	if linked:
		os.symlink(made.monitor, f'{made.monitor} link')
		names.insert(0, f'{made.monitor} link')
		made = made._replace(monitor=names[0])
	run_backup(made)
	for number in range(5):
		write(made, f'f{number}', 'f, longer')
	run_backup(made)
	assert paths_named(made) == [names] * 2
	for name_today in names:
		assert labels(made._replace(monitor=name_today), 'f0', False) == {1: None, 0: None}
	assert set(labels(on(job, 'elsewhere'), 'f0', False).values()) == {f'{made.monitor}/f0'}


# ---- history

@pytest.mark.parametrize('change', CHANGES)
def test_history_reads_each_version_by_the_path_of_its_time(change, job, tmp_path, capsys):
	# FAILS on 0.56.4: V1 says that what changed cannot be told, or is left out, or says what changed in the other folder, and no line says which folder it was
	old, new = by_two_paths(job, change)
	code, out, err = history(tmp_path, capsys, f'{new.monitor}/sub', '--files')
	assert (code, err) == (0, '')
	assert told(out) == {
		3: ('0 created, 1 modified, 0 deleted', ['modify a']),
		2: ('attributes changed; 1 created, 1 modified, 1 deleted', ['create of_new', 'delete of_old', 'modify a']),
		1: (f'0 created, 1 modified, 0 deleted  (as {old.monitor}/sub)', ['modify a']),
		0: (f'oldest kept copy  (as {old.monitor}/sub)', []),
	}
	code, out, err = history(tmp_path, capsys, f'{new.monitor}/sub/a')
	assert (code, err) == (0, '')
	assert told(out) == {
		3: (f'modified  {rv.show_size(len("new 3") + 24)}', []),
		2: (f'modified  {rv.show_size(len("new 1") + 8)}', []),
		1: (f'modified  {rv.show_size(len("old 1") + 8)}  (as {old.monitor}/sub/a)', []),
		0: (f'oldest kept copy  {rv.show_size(len("old 0"))}  (as {old.monitor}/sub/a)', []),
	}
	# the job's own folder, and an entry only the old folder held
	assert labels(new, '') == {3: None, 2: None, 1: old.monitor, 0: old.monitor}
	assert labels(new, 'sub/of_old', False) == {2: None, 0: f'{old.monitor}/sub/of_old'}


@pytest.mark.parametrize('change', ['down', 'up'])
def test_a_version_that_changed_the_other_folder_alone_is_told_from_one_that_changed_this_one(change, job, tmp_path, capsys):
	# FAILS on 0.56.4: V1 changed data/sub/a alone. That was the file of another folder where the job went by the top folder [down], and V1 is listed as a change of this one;
	# it is this folder's where the job went by data [up], and V1 is left out
	old, new = (on(job, rel) for rel in CHANGES[change])
	seed_monitor(job, {'sub/a': 'high', 'data/sub/a': 'low 0'})
	os.utime(f'{job.monitor}/sub', ns=(10 ** 18, 10 ** 18))
	run_backup(old)
	write(job, 'data/sub/a', 'low 1, longer')
	run_backup(old)
	run_backup(new)
	write_rule(new)
	code, out, err = history(tmp_path, capsys, f'{new.monitor}/sub')
	changed = '0 created, 1 modified, 0 deleted'
	then = f'  (as {old.monitor}/sub)'
	assert (code, err) == (0, '')
	assert told(out) == {2: (f'attributes changed; {changed}', []), **({1: (changed + then, [])} if change == 'up' else {}), 0: ('oldest kept copy' + then, [])}


def test_a_delete_and_a_move_in_a_version_made_by_another_path(job, tmp_path, capsys):
	# FAILS on 0.56.4: both V1 lines say `deleted`, the renamed file's too. V1, made by the old path, deletes one file of its sub and renames another, and each of those lines ends with the name of then
	old, new = (on(job, rel) for rel in CHANGES['beside'])
	seed_monitor(old, {'sub/gone': 'g', 'sub/moved': 'm'})
	seed_monitor(new, {'sub/a': 'a'})
	run_backup(old)
	os.remove(f'{old.monitor}/sub/gone')
	os.rename(f'{old.monitor}/sub/moved', f'{old.monitor}/sub/there')
	attempt_events(old, [(False, 'delete', 'sub/gone', None), (False, 'move', 'sub/there', 'sub/moved')], keep_n_versions=0)
	run_backup(new)
	write_rule(new)
	for name, said in (('gone', 'deleted'), ('moved', f'moved to {old.monitor}/sub/there')):
		then = f'  (as {old.monitor}/sub/{name})'
		code, out, err = history(tmp_path, capsys, f'{new.monitor}/sub/{name}')
		assert (code, err, told(out)) == (0, '', {1: (said + then, []), 0: (f'oldest kept copy  {rv.show_size(1)}{then}', [])})


def test_a_path_changed_twice(job, tmp_path, capsys):
	# FAILS on 0.56.4: no version says which path it was made by. V1 by a folder below, V2 by the first path again
	low = on(job, 'data')
	for number, by in enumerate((job, low, job)):
		seed_monitor(job, {'sub/a': f'high {number}' + '+' * number})
		seed_monitor(low, {'sub/a': f'low {number}' + '-' * 10 * number})
		run_backup(by)
	assert paths_named(job) == [[job.monitor], [low.monitor], [job.monitor]]
	assert labels(job, 'sub/a', False) == {2: None, 1: f'{low.monitor}/sub/a', 0: None}
	assert labels(low, 'sub/a', False) == {2: f'{job.monitor}/sub/a', 1: None, 0: f'{job.monitor}/sub/a'}
	for now, other, numbers in ((job, low, (1,)), (low, job, (0, 2))):
		write_rule(now)
		for number in range(3):
			mine = destination(tmp_path, f'{os.path.basename(now.monitor)}{number}')
			code, out, err = restore(tmp_path, capsys, f'{now.monitor}/sub', mine, '--version', str(number))
			assert (code, err) == (0, whose_files(number, other, now, command_for(job, other, now)) if number in numbers else ''), out


def test_a_list_is_opened_only_for_a_version_that_may_give_a_line(job, monkeypatch):
	# FAILS on a first draft of round 0.56.5: the path of every version was read, of those that hold nothing of the path too. V2 makes the file late and V3 removes it
	seed_monitor(job, {'a': 'a'})
	run_backup(job)
	for number in range(1, 5):
		write(job, 'a', 'a' + ', longer' * number)
		if number == 2:
			write(job, 'late', 'l')
		elif number == 3:
			os.remove(f'{job.monitor}/late')
		run_backup(job)
	asked, real = [], rv.made_under
	monkeypatch.setattr(rv, 'made_under', lambda job_vault, version, reading: asked.append(version.number) or real(job_vault, version, reading))
	assert [(row.version.number, row.event) for row in rv.file_history(job.job_vault, versions(job), job.monitor, 'late')] == [(3, 'delete'), (2, 'create')]
	assert asked == [3, 2]


# ---- restore

@pytest.mark.parametrize('pick', ['version', 'at'])
@pytest.mark.parametrize('change', CHANGES)
def test_a_restore_says_whose_files_it_hands_out(change, pick, job, tmp_path, capsys, monkeypatch):
	# FAILS on 0.56.4: the files of the other folder, exit 0, with no line
	old, new = by_two_paths(job, change)
	command = command_for(job, old, new)
	line = whose_files(1, old, new, command)
	if pick == 'at':
		# a day between two versions
		real = rv.list_versions
		monkeypatch.setattr(rv, 'list_versions', lambda job_vault: [kept._replace(timestamp=86400.0 * (kept.number + 1)) for kept in real(job_vault)])
	asked = lambda number: ('--version', str(number)) if pick == 'version' else ('--at', f'1970-01-0{number + 2}_12-00-00_+0000')
	for number, text, said in ((1, 'old 1, longer', line), (2, 'new 1, longer', ''), (3, 'new 3' + ', longer' * 3, '')):
		mine = destination(tmp_path, f'mine{number}')
		code, out, err = restore(tmp_path, capsys, f'{new.monitor}/sub', mine, *asked(number))
		assert (code, err) == (0, said), out
		assert tree(f'{mine}/sub')['a'] == text
	if command:
		# the command as it is printed gives the files of the path typed
		mine, words = destination(tmp_path, 'by_the_command'), shlex.split(line.rpartition(' is ')[2])
		code, out, err = restore(tmp_path, capsys, *words, mine, *asked(1))
		assert code == 0 and tree(f'{mine}/sub') == {'a': 'new 1, longer', 'of_new': 'n'}, out + err


def test_in_place_the_line_says_where_its_command_would_put_the_files(job, tmp_path, capsys):
	# FAILS on 0.56.4: no line. The version's own data/sub cannot be put back in place at data/sub: with --in-place its command goes one level too deep, which the line says, and into a folder it is right
	old, new = by_two_paths(job, 'down')
	too_deep = f'{new.monitor}/data/sub'
	said = whose_files(1, old, new, f'--job {job.job_name} data/sub', in_place=too_deep)
	code, out, err = restore(tmp_path, capsys, f'{new.monitor}/sub', '--in-place', '--version', '1')
	assert (code, err) == (0, said), out
	assert tree(f'{new.monitor}/sub') == {'a': 'old 1, longer', 'of_old': 'o'}
	words = shlex.split(re.search(r' is (--job .*), into a folder \(', err)[1])
	mine = destination(tmp_path)
	code, out, err = restore(tmp_path, capsys, *words, mine, '--version', '1')
	assert code == 0 and tree(f'{mine}/sub') == {'a': 'new 1, longer', 'of_new': 'n'}, out + err
	os.mkdir(os.path.dirname(too_deep))
	code, out, err = restore(tmp_path, capsys, *words, '--in-place', '--version', '1')
	assert code == 0 and tree(too_deep) == {'a': 'new 1, longer', 'of_new': 'n'}, out + err


@pytest.mark.parametrize('name', ['-x', '-x y', 'a b', "it's", '--version'])
def test_the_command_names_any_place(name, job, tmp_path, capsys):
	# FAILS on 0.56.4: no line. A place that begins with a - would be read as an option
	new = on(job, name)
	seed_monitor(job, {'sub/a': 'high', f'{name}/sub/a': 'low'})
	run_backup(job)
	run_backup(new)
	write_rule(new)
	code, out, err = restore(tmp_path, capsys, f'{new.monitor}/sub', destination(tmp_path), '--version', '0')
	assert code == 0 and err.startswith(whose_files(0, job, new)[:-1] + '; its '), out + err
	mine = destination(tmp_path, 'by_the_command')
	code, out, err = restore(tmp_path, capsys, *shlex.split(err.rpartition(' is ')[2]), mine, '--version', '0')
	assert code == 0 and tree(mine) == {'sub/': None, 'sub/a': 'low'}, out + err


def test_the_lines_are_safe_to_print(job, tmp_path, capsys):
	# FAILS on 0.56.4: no line. A folder's name can hold any character, and the lines go to a terminal
	old, new = on(job, '\x1b[31mred'), on(job, '\x1b[32mgreen')
	seed_monitor(old, {'sub/a': 'a'})
	run_backup(old)
	write(old, 'sub/a', 'a, longer')
	run_backup(old)
	write_rule(new)
	red, green = (f'{job.monitor}/\\x1b[{name}' for name in ('31mred', '32mgreen'))
	code, out, err = history(tmp_path, capsys, f'{new.monitor}/sub')
	assert (code, told(out)) == (0, {1: (f'0 created, 1 modified, 0 deleted  (as {red}/sub)', []), 0: (f'oldest kept copy  (as {red}/sub)', [])})
	code, out, err = restore(tmp_path, capsys, f'{new.monitor}/sub', destination(tmp_path), '--version', '1')
	assert (code, err) == (0, f'V1 was made while the job went by {red}: restoring its {red}/sub\n'), out
	as_an_older_release_wrote(*versions(job))
	code, out, err = restore(tmp_path, capsys, f'{new.monitor}/sub', destination(tmp_path, 'older'), '--version', '1')
	assert (code, err) == (0, f"V1 was made while the job went by another path: what is restored for {green}/sub may be another folder's\n"), out


@pytest.mark.usefixtures('root_records')
def test_the_picker_and_a_whole_job_say_it_too_and_accept_does_not(job, tmp_path, capsys, monkeypatch):
	# FAILS on 0.56.4: no line. The whole job in place is asked about after it, and --accept copies nothing
	old, new = by_two_paths(job, 'down')
	monkeypatch.setattr(sys, 'stdin', Terminal('1\n'))
	mine = destination(tmp_path, 'one')
	code, out, err = restore(tmp_path, capsys, f'{new.monitor}/sub/a', mine)
	assert code == 0 and tree(mine) == {'a': 'old 1, longer'}, out + err
	assert re.search(r'^  V1  .*  \(as ' + re.escape(f'{old.monitor}/sub/a') + r'\)$', err, re.MULTILINE)
	assert err.endswith(whose_files(1, old, new, f'--job {job.job_name} data/sub/a', 'sub/a'))
	whole = f'V1 was made while the job went by {old.monitor}: restoring its {old.monitor}; its {new.monitor} is --job {job.job_name} data'
	mine = destination(tmp_path, 'whole')
	with monkeypatch.context() as patched:
		patched.setattr(rv, 'copy_command', lambda source, dest: ['false'])
		code, out, err = restore(tmp_path, capsys, new.monitor, mine, '--version', '1')
	assert code == rv.EXIT_COMMAND_FAILED and err.startswith(whole + '\n'), out + err
	code, out, err = restore(tmp_path, capsys, new.monitor, mine, '--version', '1', '--accept')
	assert (code, err) == (0, ''), out
	shutil.rmtree(new.monitor)
	os.mkdir(new.monitor)
	monkeypatch.setattr(sys, 'stdin', Terminal('no\n'))
	code, out, err = restore(tmp_path, capsys, new.monitor, '--in-place', '--version', '1')
	whole += f', into a folder (in place that would go to {new.monitor}/data)\n'
	assert code == rv.EXIT_COMMAND_FAILED and err.startswith(whole) and len(err) > len(whole) and os.listdir(new.monitor) == [], out + err


def test_the_old_folder_typed_after_a_change_to_the_one_above(job, tmp_path, capsys):
	# FAILS on 0.56.4: no line. The version holds the folder typed as its top one, and one named like it below that
	low = on(job, 'data')
	seed_monitor(low, {'a': 'a', 'data/b': 'b'})
	run_backup(low)
	run_backup(job)
	write_rule(job)
	mine = destination(tmp_path)
	said = whose_files(0, low, job, f'--job {job.job_name} .', 'data')
	code, out, err = restore(tmp_path, capsys, low.monitor, mine, '--version', '0')
	assert (code, err, tree(mine)) == (0, said, {'data/': None, 'data/b': 'b'}), out
	mine = destination(tmp_path, 'by_the_command')
	code, out, err = restore(tmp_path, capsys, '--job', job.job_name, '.', mine, '--version', '0')
	[top] = os.listdir(mine)
	assert code == 0 and tree(f'{mine}/{top}') == {'a': 'a', 'data/': None, 'data/b': 'b'}, out + err
	code, out, err = restore(tmp_path, capsys, low.monitor, '--in-place', '--version', '0')
	assert (code, err) == (0, said[:-1] + f', into a folder (in place that would go to {job.monitor})\n'), out


def test_the_command_is_named_only_where_the_version_holds_that_place(job, tmp_path, capsys):
	# FAILS on 0.56.4: no line. The files were moved into the folder the job goes by now, which the version does not hold: what is restored is what was asked for
	seed_monitor(job, {'sub/a': 'a'})
	run_backup(job)
	write(job, 'sub/a', 'a 1, longer')
	run_backup(job)
	os.mkdir(f'{job.monitor}/data')
	os.rename(f'{job.monitor}/sub', f'{job.monitor}/data/sub')
	now = on(job, 'data')
	run_backup(now)
	write_rule(now)
	mine = destination(tmp_path)
	code, out, err = restore(tmp_path, capsys, f'{now.monitor}/sub', mine, '--version', '1')
	assert (code, err, tree(mine)) == (0, whose_files(1, job, now), {'sub/': None, 'sub/a': 'a 1, longer'}), out


@pytest.mark.parametrize('change', CHANGES)
def test_a_path_changed_right_after_the_first_backup_is_told_too(change, job, tmp_path, capsys):
	# FAILS on 0.56.4: V0 gives the old folder's files with no word. The likeliest change of all: the path was put right. V0's list holds no row, so its header alone tells
	old, new = (on(job, rel) for rel in CHANGES[change])
	seed_monitor(old, {'sub/a': 'old 0'})
	seed_monitor(new, {'sub/a': 'new 0, longer'})
	run_backup(old)
	run_backup(new)
	write_rule(new)
	mine = destination(tmp_path)
	code, out, err = restore(tmp_path, capsys, f'{new.monitor}/sub', mine, '--version', '0')
	assert (code, err) == (0, whose_files(0, old, new, command_for(job, old, new))), out
	assert tree(f'{mine}/sub') == {'a': 'old 0'}
	assert labels(new, 'sub/a', False) == {1: None, 0: f'{old.monitor}/sub/a'}


@pytest.mark.parametrize('now', ['data', 'root'])
def test_a_job_that_went_or_goes_by_the_root_folder(now, job, tmp_path, capsys):
	# FAILS on 0.56.4: V0 has no name of then, and its files are handed out with no word. / is the one path that ends in a slash
	old, new = by_the_root_folder(job, now)
	typed = f'{new.monitor.rstrip("/")}/sub'
	code, out, err = history(tmp_path, capsys, typed, '--files')
	assert (code, err) == (0, '')
	assert told(out) == {1: ('0 created, 1 modified, 0 deleted', ['modify a']), 0: (f'oldest kept copy  (as {old.monitor.rstrip("/")}/sub)', [])}
	mine = destination(tmp_path)
	code, out, err = restore(tmp_path, capsys, typed, mine, '--version', '0')
	assert (code, err, tree(mine)) == (0, whose_files(0, old, new, command_for(job, old, new)), {'sub/': None, 'sub/a': 'of data' if now == 'root' else 'of /'}), out


def the_oldest_version_left_after_a_prune(job):
	'''Keep 1, which keeps two: the version asked is the oldest kept, the first one pruned, so nothing is below it to compare it with, and a file of that name is in both folders. (old, new, the version, whether it holds new's sub too)'''
	seed_monitor(job, {'sub/a': 'old', 'data/sub/a': 'new'})
	run_backup(job)
	for text in ('longer', 'longer still'):
		write(job, 'data/sub/a', f'new, {text}')
		write(job, 'sub/a', f'old, {text}')
		run_backup(job, keep_n_versions=1)
	assert [version.number for version in versions(job)] == [1, 2]
	return job, on(job, 'data'), 1, True


def a_first_version_that_holds_an_entry_named_like_its_folder(job):
	old = on(job, 'proj')
	seed_monitor(old, {'proj/k': 'k', 'sub/a': 'old'})
	run_backup(old)
	return old, job, 0, False


def one_row_of_many_that_would_fit_the_later_path(job):
	'''The job on data, which holds a data of its own: its path goes up, and one of 31 changes is of a place that the version holds under the new path too.'''
	old = on(job, 'data')
	seed_monitor(old, {**{f'sub/f{number}': 'old' for number in range(30)}, 'data/sub/f1': 'inner'})
	run_backup(old)
	for number in range(30):
		write(old, f'sub/f{number}', 'old, longer')
	write(old, 'data/sub/f1', 'inner, longer')
	run_backup(old)
	return old, job, 1, False


@pytest.mark.parametrize('shape', [the_oldest_version_left_after_a_prune, a_first_version_that_holds_an_entry_named_like_its_folder, one_row_of_many_that_would_fit_the_later_path])
def test_a_version_whose_rows_would_fit_two_paths_is_told_by_its_header(shape, job, tmp_path, capsys):
	# FAILS on 0.56.4: another folder's files with no word. Told from the rows and the version, each of these got no line, or one that named a wrong path
	old, new, number, held = shape(job)
	write_rule(new)
	mine = destination(tmp_path)
	code, out, err = restore(tmp_path, capsys, f'{new.monitor}/sub', mine, '--version', str(number))
	assert (code, err) == (0, whose_files(number, old, new, command_for(job, old, new) if held else '')), out
	assert set(tree(f'{mine}/sub').values()) <= {'old', 'old, longer'}


# ---- what counts as another path

@pytest.mark.parametrize('link', ['ones_own', 'not_ones_own'])
def test_a_link_to_the_jobs_folder_as_a_version_was_made_is_no_other_path(link, job, tmp_path, capsys):
	# FAILS on 0.56.4: V1 says that what changed cannot be told. A daemon started before the disk of a link was there goes by the path as the row has it: its lists name that one and,
	# the disk there by then, where it led, so a command that goes by either knows the folder. Whose link it is makes no difference
	os.makedirs(f'{tmp_path}/shared')
	os.chmod(f'{tmp_path}/shared', 0o777 if link == 'not_ones_own' else 0o755)
	os.symlink(job.monitor, f'{tmp_path}/shared/link')
	by_link = job._replace(monitor=f'{os.path.realpath(tmp_path)}/shared/link')
	seed_monitor(job, {'sub/a': 'a'})
	run_backup(by_link)
	write(job, 'sub/a', 'a 1, longer')
	run_backup(by_link)
	write_rule(job)
	code, out, err = history(tmp_path, capsys, f'{job.monitor}/sub', '--files')
	assert (code, err, told(out)) == (0, '', {1: ('0 created, 1 modified, 0 deleted', ['modify a']), 0: ('oldest kept copy', [])})
	mine = destination(tmp_path)
	code, out, err = restore(tmp_path, capsys, f'{job.monitor}/sub', mine, '--version', '1')
	assert (code, err, tree(f'{mine}/sub')) == (0, '', {'a': 'a 1, longer'}), out


def looks_at(monkeypatch, path):
	'''The names at and below path that the os functions that look at a name are asked for from now on, filled as they are.'''
	looked = []
	def counting(real):
		def look(asked='.', *args, **kwargs):
			if isinstance(asked, (str, bytes, os.PathLike)) and f'{os.fsdecode(asked)}/'.startswith(f'{path}/'):
				looked.append(os.fsdecode(asked))
			return real(asked, *args, **kwargs)
		return look
	for name in ('access', 'listdir', 'lstat', 'open', 'readlink', 'scandir', 'stat', 'statvfs'):
		monkeypatch.setattr(os, name, counting(getattr(os, name)))
	return looked


def test_a_link_left_at_the_former_path_hides_no_change_of_path(job, tmp_path, capsys, monkeypatch):
	# FAILS on 0.56.4: V0's file is the old site's, handed out with no word. The job went by www, its row was turned to www2, made beside it, and later a link was left at www: both
	# names lead to one folder today, and did not as V0 was made. And no command looks at the former path, which can lie on a mount whose server is gone
	old, new = on(job, 'www'), on(job, 'www2')
	seed_monitor(old, {'index': 'old site'})
	seed_monitor(new, {'index': 'new site, longer'})
	run_backup(old)
	run_backup(new)
	write_rule(new)
	os.rename(old.monitor, f'{old.monitor}.old')
	os.symlink('www2', old.monitor)
	mine = destination(tmp_path)
	looked = looks_at(monkeypatch, old.monitor)
	code, out, err = history(tmp_path, capsys, f'{new.monitor}/index')
	assert (code, err) == (0, '')
	assert told(out) == {1: (f'modified  {rv.show_size(len("new site, longer"))}', []), 0: (f'oldest kept copy  {rv.show_size(len("old site"))}  (as {old.monitor}/index)', [])}
	code, out, err = restore(tmp_path, capsys, f'{new.monitor}/index', mine, '--version', '0')
	assert (code, err, tree(mine)) == (0, whose_files(0, old, new, rel='index'), {'index': 'old site'}), out
	assert looked == []


# ---- the lists of older releases

@pytest.fixture(scope='module')
def release_0564(tmp_path_factory):
	'''reverberator.py as 0.56.4 has it, out of the repository: what an older list is read by is that release, not a memory of it.'''
	path = tmp_path_factory.mktemp('release') / 'reverberator_0564.py'
	with open(path, 'wb') as f:
		if subprocess.run(['git', 'show', 'ce526b2:reverberator.py'], stdout=f, stderr=subprocess.DEVNULL, cwd=os.path.dirname(rv.__file__)).returncode:
			pytest.skip('a copy of the repository without the commit of 0.56.4')
	spec = importlib.util.spec_from_file_location('reverberator_0564', path)
	module = importlib.util.module_from_spec(spec)
	# its dataclasses and named tuples look their module up
	sys.modules[spec.name] = module
	spec.loader.exec_module(module)
	# before anything of it runs: a second load of the program has the real syncfs, and a test never syncs the filesystem under the basetemp, which can hold live trees
	module.LIBC_SYNCFS = syncfs_stand_in
	assert module.__version__ == '0.56.4' and not hasattr(module, 'made_under')
	yield module
	del sys.modules[spec.name]


def test_no_load_of_an_older_release_keeps_the_real_syncfs(release_0564, monkeypatch):
	# the check isolated_runtime() makes before every test names the fixture's load where its stand-in is not set
	assert with_the_real_syncfs() == []
	monkeypatch.setattr(release_0564, 'LIBC_SYNCFS', REAL_LIBC_SYNCFS)
	assert with_the_real_syncfs() == [release_0564.__name__]


def said_by(module, job, tmp_path, capsys, *argv):
	'''(exit code, stdout, stderr) of a command as module runs it.'''
	capsys.readouterr()
	code = module.run_command([*argv, '--rule', job.rule_path, '--state_dir', str(tmp_path / 'state')])
	return code, *capsys.readouterr()


def restored_by(module, job, tmp_path, capsys, path, *argv):
	'''said_by() of a restore into a folder of its own, and what it left there, times and modes too.'''
	mine = destination(tmp_path, 'restored')
	said = said_by(module, job, tmp_path, capsys, 'restore', path, mine, *argv)
	left = {rel: entry for rel, entry in snapshot_tree(mine).items() if rel}
	shutil.rmtree(mine)
	return said, left


@pytest.mark.parametrize('change', CHANGES)
def test_history_reads_the_lists_of_an_older_release_as_that_release_did(change, release_0564, job, tmp_path, capsys):
	# pin: they name no path. V0 and V1 are an older release's, the job's path changed after them; then all four are
	old, new = by_two_paths(job, change)
	paths = [os.path.join(new.monitor, rel) for rel in ('', 'sub', 'sub/a', 'sub/of_old', 'sub/of_new', 'data')]
	theirs = lambda: [said_by(release_0564, new, tmp_path, capsys, 'history', path, '--files') for path in paths]
	ours = lambda: [said_by(rv, new, tmp_path, capsys, 'history', path, '--files') for path in paths]
	for older in (versions(job)[:2], versions(job)):
		as_an_older_release_wrote(*older)
		dated_by_their_folders(*versions(job))
		assert ours() == theirs()
	if change == 'beside':
		assert told(ours()[1][1]) == {3: ('0 created, 1 modified, 0 deleted', ['modify a']), 2: ('attributes changed; 1 created, 1 modified, 1 deleted', ['create of_new', 'delete of_old', 'modify a']),
			1: (UNTOLD, []), 0: ('oldest kept copy', [])}


@pytest.mark.parametrize('rows, said', [
	([('sub/a', 'modify', None)], True),
	([('data/sub/a', 'modify', None), ('sub/a', 'modify', None)], True),
	([('data/sub/a', 'modify', None), ('data/', 'attrib', None)], False),
	([('data2/a', 'modify', None)], True),
	([('data/sub/b', 'move', 'sub/a')], True),
	([], False)], ids=['outside', 'one_of_two_outside', 'inside', 'a_name_that_begins_like_todays_path', 'a_move_from_outside', 'no_row'])
def test_a_restore_says_what_an_older_releases_list_can_tell(rows, said, job, tmp_path, capsys, monkeypatch):
	# FAILS on 0.56.4 where a line is said; inside and no_row are pins. The path was the top folder and is data in it. Where every name of the list lies inside today's path nothing tells (docs/limitations.md).
	# inside holds the job's own row too, which names the path itself with a slash after it
	now = on(job, 'data')
	write_committed_version(job, 0, {'sub/a': 'high', 'data/sub/a': 'low'}, '2021-01-01_00-00-00_-0800', rows=rows)
	as_an_older_release_wrote(*versions(job))
	os.mkdir(rv.staging_path(job.job_vault))
	write_rule(now)
	os.makedirs(now.monitor)
	line = f"V0 was made while the job went by another path: what is restored for {now.monitor}/sub may be another folder's\n" if said else ''
	mine = destination(tmp_path)
	code, out, err = restore(tmp_path, capsys, f'{now.monitor}/sub', mine, '--version', '0')
	assert (code, err, tree(mine)) == (0, line, {'sub/': None, 'sub/a': 'high'}), out
	mine = destination(tmp_path, 'stopped')
	with monkeypatch.context() as patched:
		patched.setattr(rv, 'copy_command', lambda source, dest: ['false'])
		assert restore(tmp_path, capsys, f'{now.monitor}/sub', mine, '--version', '0')[0] == rv.EXIT_COMMAND_FAILED
	code, out, err = restore(tmp_path, capsys, f'{now.monitor}/sub', mine, '--version', '0', '--accept')
	assert (code, err) == (0, ''), out


def test_data_moved_with_a_link_left_in_its_place(job, tmp_path, capsys):
	# FAILS on 0.56.4: no line of this release's lists. The job's data was moved, a link left at its path and the row turned to where the data is now, as the daemon does itself at its next start.
	# This release's lists name the path of then, which is true. An older release's say that the path was another one, which is as true
	old, new = on(job, 'shared/data'), on(job, 'disk')
	seed_monitor(old, {'sub/a': 'a'})
	run_backup(old)
	write(old, 'sub/a', 'a, longer')
	os.chmod(old.monitor, 0o750)
	run_backup(old)
	os.rename(old.monitor, new.monitor)
	os.symlink(new.monitor, old.monitor)
	write_rule(new)
	older = f"V1 was made while the job went by another path: what is restored for {new.monitor}/sub may be another folder's\n"
	for lists, line in (('this_release', whose_files(1, old, new)), ('older', older)):
		if lists == 'older':
			as_an_older_release_wrote(*versions(job))
		mine = destination(tmp_path, lists)
		code, out, err = restore(tmp_path, capsys, f'{new.monitor}/sub', mine, '--version', '1')
		assert (code, err, tree(f'{mine}/sub')) == (0, line, {'a': 'a, longer'}), out


# names that repeat at every depth, so that a place under one path is often a place under another one
FOLDERS = ('', 'a', 'b', 'a/a', 'a/b', 'b/a', 'a/a/a', 'a/a/b', 'a/b/a')


def random_batch(draw, job, folders, number):
	'''One to four random changes of job's tree, and their raw events.'''
	raised = []
	at = lambda rel: os.path.join(job.monitor, rel) if rel else job.monitor
	for _ in range(draw.randint(1, 4)):
		places = [folder for folder in folders if os.path.isdir(at(folder))]
		place = draw.choice(places)
		name = os.path.join(place, f'f{draw.randrange(4)}')
		there = os.path.lexists(at(name))
		act = draw.choice(['write', 'write', 'remove', 'chmod', 'move', 'remove_folder', 'make_folder', 'move_folder', 'chmod_folder'])
		if act == 'write':
			write(job, name, 'x' * draw.randint(1, 5000))
			raised.append((False, 'modify' if there else 'create', name, None))
		elif act == 'remove' and there:
			os.remove(at(name))
			raised.append((False, 'delete', name, None))
		elif act == 'chmod' and there:
			os.chmod(at(name), draw.choice([0o600, 0o640, 0o644]))
			raised.append((False, 'attrib', name, None))
		elif act == 'chmod_folder':
			# the job's own folder too, whose change of attributes makes a version of its own
			os.chmod(at(place), draw.choice([0o700, 0o750, 0o755]))
			raised.append((True, 'attrib', place, None))
		elif act == 'move' and there:
			to = os.path.join(draw.choice(places), f'f{draw.randrange(4)}')
			if to != name:
				os.rename(at(name), at(to))
				raised.append((False, 'move', to, name))
		elif act == 'remove_folder' and place and draw.random() < 0.4:
			shutil.rmtree(at(place))
			raised.append((True, 'delete', place, None))
		elif act == 'make_folder':
			made = draw.choice(folders)
			if made and not os.path.lexists(at(made)) and os.path.isdir(at(os.path.dirname(made))):
				os.mkdir(at(made))
				raised.append((True, 'create', made, None))
		elif act == 'move_folder' and place:
			to = os.path.join(draw.choice(['', 'a', 'b']), draw.choice(['a', 'b', f'm{number}']))
			if not os.path.lexists(at(to)) and os.path.isdir(at(os.path.dirname(to))) and not f'{to}/'.startswith(f'{place}/'):
				os.rename(at(place), at(to))
				folders.append(to)
				raised.append((True, 'move', to, place))
	return raised


@pytest.mark.parametrize('lists', ['new', 'both', 'old'])
@pytest.mark.parametrize('by', ['events', 'comparison'])
@pytest.mark.parametrize('seed', range(3))
@pytest.mark.usefixtures('root_records')
def test_where_the_path_never_changed_every_word_is_0_56_4s(seed, by, lists, release_0564, job, tmp_path, capsys, monkeypatch):
	# pin: random jobs whose folder has a name that is there again below it. Every history, and restores by version and by the picker, with this release's lists, an older one's, and both in one vault.
	# They swap no two folders in one batch, after which a history has a `moved from` row that 0.56.4's has not, as it should
	job, draw, folders = on(job, 'a'), random.Random(f'{seed}{by}'), list(FOLDERS)
	seed_monitor(job, {f'{folder}/f{number}'.lstrip('/'): 'v0' for folder in folders for number in range(3)})
	run_backup(job)
	for number in range(12):
		raised = random_batch(draw, job, folders, number)
		if raised and by == 'events':
			attempt_events(job, raised, only_sync_attributes=bool(seed % 2), keep_n_versions=0)
		elif raised:
			run_backup(job, only_sync_attributes=bool(seed % 2))
	kept = versions(job)
	assert len(kept) > 5
	as_an_older_release_wrote(*{'new': (), 'both': kept[:len(kept) // 2], 'old': kept}[lists])
	dated_by_their_folders(*kept)
	write_rule(job)
	held = sorted({rel for version in kept for rel, _ in rv.iter_version_entries(job.job_vault, version.number, '')})
	for rel in held:
		argv = ('history', os.path.join(job.monitor, rel), '--files')
		assert said_by(rv, job, tmp_path, capsys, *argv) == said_by(release_0564, job, tmp_path, capsys, *argv), rel
	for version in kept:
		rel = draw.choice([rel for rel, _ in rv.iter_version_entries(job.job_vault, version.number, '')])
		argv = (os.path.join(job.monitor, rel), '--version', str(version.number))
		assert restored_by(rv, job, tmp_path, capsys, *argv) == restored_by(release_0564, job, tmp_path, capsys, *argv), rel
	# the second of the versions that differ, which 0.56.4 takes by its row and this release by its number
	second = rv.restore_candidates(job.job_vault, kept, job.monitor, '', 'folder')[1].version.number
	picked = []
	for module, typed in ((rv, second), (release_0564, 2)):
		monkeypatch.setattr(sys, 'stdin', Terminal(f'{typed}\n'))
		(code, out, err), left = restored_by(module, job, tmp_path, capsys, job.monitor)
		# what is said right after the pick stands on the question's line, where no terminal echoes the answer
		rows = [re.sub(r'^ +\d+  V', '  V', line.split('q to cancel] ')[-1]) for line in err.splitlines()]
		picked.append((code, out, rows, left))
	assert picked[0] == picked[1] and picked[0][0] == 0


@pytest.mark.parametrize('by', ['its_folder', 'a_link_to_it'])
def test_an_older_release_reads_these_lists_and_goes_on(by, release_0564, job, tmp_path, capsys, monkeypatch):
	# pin: it skips a list's first line, which names one path or, for a job that goes through a link, two. Its commands say the same with this release's lists as with its own, its daemon
	# scans, backs up and prunes the vault, and this release reads what that leaves
	# the commands are asked by the folder itself, the job's path as it is or where its link leads
	folder, names = job.monitor, [job.monitor]
	if by == 'a_link_to_it':
		os.symlink(folder, f'{tmp_path}/link')
		names.insert(0, f'{tmp_path}/link')
		job = job._replace(monitor=names[0])
	seed_monitor(job, {'d/a': 'a0', 'b': 'b0', 'e/f': 'f'})
	run_backup(job)
	states = {0: snapshot_tree(job.monitor)}
	write(job, 'd/a', 'a1, longer')
	os.rename(f'{job.monitor}/e', f'{job.monitor}/d/e')
	run_backup(job)
	states[1] = snapshot_tree(job.monitor)
	write_rule(job)
	asked = [('history', folder, '--files'), ('history', f'{folder}/d', '--files'), ('history', f'{folder}/d/a'), ('status', '--json')]
	ask = lambda module: ([said_by(module, job, tmp_path, capsys, *argv) for argv in asked], [restored_by(module, job, tmp_path, capsys, f'{folder}/d', '--version', str(number)) for number in (0, 1)])
	whole = []
	for version in versions(job):
		with open(version.change_list, 'rb') as f:
			whole.append(f.read())
	with_our_lists = ask(release_0564)
	as_an_older_release_wrote(*versions(job))
	assert with_our_lists == ask(release_0564) and with_our_lists[0][0][0] == 0
	for version, data in zip(versions(job), whole, strict=True):
		relist(version.change_list, lambda first, rest: data)
	with monkeypatch.context() as patched:
		patched.setattr(harness, 'rv', release_0564)
		for number in (2, 3, 4):
			write(job, 'b', 'b' * (100 + number))
			run_backup(job, keep_n_versions=0 if number < 4 else 4)
			states[number] = snapshot_tree(job.monitor)
	numbers = [version.number for version in versions(job)]
	assert 0 not in numbers and {1, 4} <= set(numbers)
	# the record of the top folder's attributes is read as root alone
	assert [line for line in check_vault(job.job_vault, {number: states[number] for number in numbers}, set()) if ":'': " not in line] == []
	assert paths_named(job) == [names if number < 2 else [] for number in numbers]
	dated_by_their_folders(*versions(job))
	*ours, (code, out, err) = ask(rv)[0]
	view = json.loads(out)
	# two keys that the older release does not have
	del view['daemon']['rule_changed'], view['jobs'][0]['first_backup_since']
	*theirs, (older_code, older_out, older_err) = ask(release_0564)[0]
	assert ours == theirs and (code, view, err) == (older_code, json.loads(older_out), older_err)


# ---- a list that is damaged, gone or not to be read

def unsaid(number, typed):
	'''The line a restore says of version number, for the path typed, where its change list does not tell under which path it was made.'''
	return f"V{number}: its change list does not tell under which path it was made: if the job's path was changed since, what is restored for {typed} may be another folder's\n"


PATH = b'path under "%s"'
# {what became of the list: (what it holds in place of its first line and the rest, what its first line then gives: the path's name, that of an older release's list, which names none, or neither)}
DAMAGES = {
	'an_older_releases_header': (lambda path, rest: b'path' + COLUMNS + rest, 'older'),
	'cut_inside_the_words': (lambda path, rest: b'path un', 'neither'),
	'cut_inside_the_name': (lambda path, rest: (PATH % path)[:-5], 'neither'),
	'cut_right_after_the_name': (lambda path, rest: PATH % path, 'named'),
	'zeros_from_inside_the_name_on': (lambda path, rest: (PATH % path)[:-5] + bytes(4096), 'neither'),
	'zeros_from_the_name_on': (lambda path, rest: PATH % path + bytes(4096), 'named'),
	'zeros_alone': (lambda path, rest: bytes(4096), 'neither'),
	'empty': (lambda path, rest: b'', 'neither'),
	'line_ends_of_two_bytes': (lambda path, rest: (PATH % path + COLUMNS + rest).replace(b'\n', b'\r\n'), 'named'),
	'no_quotes': (lambda path, rest: b'path under ' + path + COLUMNS + rest, 'neither'),
	'not_utf_8': (lambda path, rest: PATH % (path + b'\xff') + COLUMNS + rest, 'neither'),
	'a_number': (lambda path, rest: b'path under 5' + COLUMNS + rest, 'neither'),
	'null': (lambda path, rest: b'path under null' + COLUMNS + rest, 'neither'),
	'an_object': (lambda path, rest: b'path under {"a": 1}' + COLUMNS + rest, 'neither'),
	'an_array': (lambda path, rest: b'path under ["x"]' + COLUMNS + rest, 'neither'),
	'no_name': (lambda path, rest: b'path under ""' + COLUMNS + rest, 'neither'),
	'a_relative_path': (lambda path, rest: b'path under "srv"' + COLUMNS + rest, 'neither'),
	'more_after_the_name': (lambda path, rest: PATH % path + b' x' + COLUMNS + rest, 'neither'),
}


@pytest.mark.parametrize('damage', DAMAGES)
def test_a_damaged_header_stops_no_command(damage, job, tmp_path, capsys):
	# FAILS on 0.56.4 where the path is still named, and where neither: a restore then says it cannot be told. History reads such a list as an older release's: V1's row lies outside today's path
	old, new = by_two_paths(job, 'beside')
	written, gives = DAMAGES[damage]
	relist(versions(job)[1].change_list, lambda first, rest: written(os.fsencode(old.monitor), rest))
	rows = list(rv.iter_change_list(versions(job)[1].change_list))
	assert paths_named(job) == [[old.monitor], {'named': [old.monitor], 'older': [], 'neither': None}[gives], [new.monitor], [new.monitor]]
	code, out, err = history(tmp_path, capsys, f'{new.monitor}/sub', '--files')
	assert (code, err) == (0, '')
	changed = {'told': ('0 created, 1 modified, 0 deleted' + f'  (as {old.monitor}/sub)', ['modify a']), 'untold': (UNTOLD, []), 'empty': (UNTOLD_EMPTY, [])}
	# one that ends within its first line has no rows, and one of no bytes at all tells nothing
	assert told(out).get(1) == (changed['told' if gives == 'named' else 'untold'] if rows else changed.get(damage))
	mine = destination(tmp_path)
	code, out, err = restore(tmp_path, capsys, f'{new.monitor}/sub', mine, '--version', '1')
	said = {'named': whose_files(1, old, new), 'older': f"V1 was made while the job went by another path: what is restored for {new.monitor}/sub may be another folder's\n" if rows else '', 'neither': unsaid(1, f'{new.monitor}/sub')}[gives]
	assert (code, err, tree(f'{mine}/sub')) == (0, said, {'a': 'old 1, longer', 'of_old': 'o'}), out


@pytest.mark.parametrize('failing', [0, 1])
def test_a_list_that_cannot_be_read_stops_no_command_that_went_on_before(failing, release_0564, job, tmp_path, capsys, monkeypatch):
	# FAILS on 0.56.4: no line at the restore. The oldest version's list, which 0.56.4 never opened, and one whose rows a history needs. No exit code changes
	old, new = by_two_paths(job, 'down')
	lost = versions(job)[failing].change_list
	def opened(path, *args, **kwargs):
		if path == lost:
			raise OSError(errno.EIO, os.strerror(errno.EIO), path)
		return open(path, *args, **kwargs)
	for module in (rv, release_0564):
		monkeypatch.setattr(module, 'open', opened, raising=False)
	code, out, err = history(tmp_path, capsys, f'{new.monitor}/sub')
	theirs = said_by(release_0564, new, tmp_path, capsys, 'history', f'{new.monitor}/sub')
	# where 0.56.4's ends at that list, this one names it, and goes on
	assert (code, err) == (theirs[0], f"Warning: the change list of V1 cannot be read, so a move in it shows as a delete and a create: [Errno 5] Input/output error: '{lost}'\n" if failing else theirs[2]) and code == (rv.EXIT_COMMAND_FAILED if failing else 0)
	assert told(out)[0] == ('oldest kept copy' + (f'  (as {old.monitor}/sub)' if failing else ''), [])
	ours, theirs = (restored_by(module, new, tmp_path, capsys, f'{new.monitor}/sub', '--version', str(failing)) for module in (rv, release_0564))
	(code, out, err), left = theirs
	assert ours == ((code, out, unsaid(failing, f'{new.monitor}/sub') + err), left) and code == 0


def test_an_older_releases_list_whose_rows_cannot_be_read_is_said_so(job, tmp_path, capsys, monkeypatch):
	# FAILS on 0.56.4: no line. Its first line reads, and names no path; the disk fails before a row outside today's path is met
	old, new = by_two_paths(job, 'down')
	as_an_older_release_wrote(*versions(job))
	lost, rows = versions(job)[1].change_list, rv.iter_change_list
	def failing(change_list):
		if change_list == lost:
			raise OSError(errno.EIO, os.strerror(errno.EIO), change_list)
		return rows(change_list)
	monkeypatch.setattr(rv, 'iter_change_list', failing)
	mine = destination(tmp_path)
	code, out, err = restore(tmp_path, capsys, f'{new.monitor}/sub', mine, '--version', '1')
	assert (code, err) == (0, unsaid(1, f'{new.monitor}/sub')) and tree(f'{mine}/sub')['a'] == 'old 1, longer', out


@pytest.mark.parametrize('lists', ['of_this_release', 'of_an_older_one'])
def test_a_list_renamed_while_a_version_is_picked_is_found(lists, job, tmp_path, capsys, monkeypatch):
	# FAILS on 0.56.4: no line. A commit renames the list of the version before it, and the picker can stand open meanwhile
	old, new = by_two_paths(job, 'down')
	if lists == 'of_an_older_one':
		as_an_older_release_wrote(*versions(job))
	version = versions(job)[1]
	class Slow(Terminal):
		def readline(self):
			os.rename(version.change_list, rv.change_list_path(version.path, 1 << 30, 7))
			return super().readline()
	monkeypatch.setattr(sys, 'stdin', Slow('1\n'))
	mine = destination(tmp_path)
	code, out, err = restore(tmp_path, capsys, f'{new.monitor}/sub', mine)
	assert code == 0 and tree(f'{mine}/sub')['a'] == 'old 1, longer' and not os.path.exists(version.change_list), out + err
	older = f"V1 was made while the job went by another path: what is restored for {new.monitor}/sub may be another folder's\n"
	assert err.endswith(whose_files(1, old, new, f'--job {job.job_name} data/sub') if lists == 'of_this_release' else older), err
