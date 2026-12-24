'''
A job whose path was edited. A version holds places below the job's path, and its change list names whole paths, so the same words of a path mean other files
in the versions made before the edit than in those made after it. Each change list names, in its header, the path its job went by: history reads the version by it
and says which it was, and a restore says whose files it hands out. A list of a release before 0.56.5 names none, and is read as that release read it.
'''
import contextlib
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
from tests.crash_batches import attempt_events
from tests.harness import as_an_older_release_wrote, CHANGE_LIST_COLUMNS as COLUMNS, relist, run_backup, seed_monitor, write_committed_version, write_rule
from tests.test_history import history, versions, write
from tests.test_restore import destination, restore, Terminal, tree
from tests.vault_oracle import check_vault, snapshot_tree

pytestmark = pytest.mark.unit

# the job's path as its first versions were made, and the one its row was edited to, both below the top folder these tests work in
CHANGES = {'down': ('', 'data'), 'up': ('data', ''), 'down_three_levels': ('', 'data/x/y'), 'up_three_levels': ('data/x/y', ''), 'beside': ('data', 'other')}
UNTOLD = 'what changed, if anything, cannot be told: its change list names the files under another path'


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
	'''The path each version's change list names, oldest first.'''
	return [rv.made_under(job.job_vault, version, rv.vault_reading(job.job_vault)) for version in versions(job)]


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
	assert paths_named(job) == [job.monitor] * 2


@pytest.mark.parametrize('parts', [False, True])
@pytest.mark.parametrize('name', ['new\nline', 'a<LF>b', 'a<sep>b', 'a</sep/>b</LF/>', 'a\tb', ' blank at both ends ', '"quoted\\u003c\\', 'path under "x"', '#', os.fsdecode(b'bad\xff'),
	'é ☃ 😀', os.fsdecode('😀'.encode() + b'\xff'), 'a\u0085b\u2028c', '\\ud83d'])
def test_any_name_of_the_jobs_folder_is_named_exactly(name, parts, job, monkeypatch):
	# FAILS on 0.56.4: no path is named. In parts: tsvz checks the header it is given against the first line for each part after the first, and a name it writes otherwise than given would fail every backup
	if parts:
		monkeypatch.setattr(rv, 'MANIFEST_BATCH_SIZE', 2)
	made = on(job, name)
	seed_monitor(made, {f'f{number}': 'f' for number in range(5)})
	run_backup(made)
	for number in range(5):
		write(made, f'f{number}', 'f, longer')
	run_backup(made)
	assert paths_named(made) == [made.monitor] * 2
	assert labels(made, 'f0', False) == {1: None, 0: None}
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
	assert module.__version__ == '0.56.4' and not hasattr(module, 'made_under')
	yield module
	del sys.modules[spec.name]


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
	as_an_older_release_wrote(*versions(job)[:2])
	assert ours() == theirs()
	as_an_older_release_wrote(*versions(job))
	assert ours() == theirs()
	if change == 'beside':
		assert told(ours()[1][1]) == {3: ('0 created, 1 modified, 0 deleted', ['modify a']), 2: ('attributes changed; 1 created, 1 modified, 1 deleted', ['create of_new', 'delete of_old', 'modify a']),
			1: (UNTOLD, []), 0: ('oldest kept copy', [])}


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
def test_where_the_path_never_changed_every_word_is_0_56_4s(seed, by, lists, release_0564, job, tmp_path, capsys, monkeypatch):
	# pin: random jobs whose folder has a name that is there again below it. Every history, and restores by version and by the picker, with this release's lists, an older one's, and both in one vault
	job, draw, folders = on(job, 'a'), random.Random(f'{seed}{by}'), list(FOLDERS)
	seed_monitor(job, {f'{folder}/f{number}'.lstrip('/'): 'v0' for folder in folders for number in range(3)})
	run_backup(job)
	for number in range(12):
		raised = random_batch(draw, job, folders, number)
		if raised and by == 'events':
			attempt_events(job, raised, only_sync_attributes=bool(seed % 2), keep_n_versions=0)
		elif raised:
			# changes that undo each other leave nothing to commit
			with contextlib.suppress(AssertionError):
				run_backup(job, only_sync_attributes=bool(seed % 2))
	kept = versions(job)
	assert len(kept) > 5
	as_an_older_release_wrote(*{'new': (), 'both': kept[:len(kept) // 2], 'old': kept}[lists])
	write_rule(job)
	held = sorted({rel for version in kept for rel, _ in rv.iter_version_entries(job.job_vault, version.number, '')})
	for rel in held:
		argv = ('history', os.path.join(job.monitor, rel), '--files')
		assert said_by(rv, job, tmp_path, capsys, *argv) == said_by(release_0564, job, tmp_path, capsys, *argv), rel
	for version in kept:
		rel = draw.choice([rel for rel, _ in rv.iter_version_entries(job.job_vault, version.number, '')])
		argv = (os.path.join(job.monitor, rel), '--version', str(version.number))
		assert restored_by(rv, job, tmp_path, capsys, *argv) == restored_by(release_0564, job, tmp_path, capsys, *argv), rel
	picked = []
	for module in (rv, release_0564):
		monkeypatch.setattr(sys, 'stdin', Terminal('2\n'))
		picked.append(restored_by(module, job, tmp_path, capsys, job.monitor))
	assert picked[0] == picked[1] and picked[0][0][0] == 0


def test_an_older_release_reads_these_lists_and_goes_on(release_0564, job, tmp_path, capsys, monkeypatch):
	# pin: it skips a list's first line. Its commands say the same with this release's lists as with its own, its daemon scans, backs up and prunes the vault, and this release reads what that leaves
	seed_monitor(job, {'d/a': 'a0', 'b': 'b0', 'e/f': 'f'})
	run_backup(job)
	states = {0: snapshot_tree(job.monitor)}
	write(job, 'd/a', 'a1, longer')
	os.rename(f'{job.monitor}/e', f'{job.monitor}/d/e')
	run_backup(job)
	states[1] = snapshot_tree(job.monitor)
	write_rule(job)
	asked = [('history', job.monitor, '--files'), ('history', f'{job.monitor}/d', '--files'), ('history', f'{job.monitor}/d/a'), ('status', '--json')]
	ask = lambda module: ([said_by(module, job, tmp_path, capsys, *argv) for argv in asked], [restored_by(module, job, tmp_path, capsys, f'{job.monitor}/d', '--version', str(number)) for number in (0, 1)])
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
	assert paths_named(job) == [job.monitor if number < 2 else None for number in numbers]
	assert ask(rv)[0] == ask(release_0564)[0]
