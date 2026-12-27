'''
Round 0.56.7: a person finds the version they mean by the time they remember, picks it by its own number, and is told the truth where something cannot be read or was never there.
'''
import io
import json
import os
import sys
from collections import OrderedDict

import pytest

import reverberator as rv
from tests.conftest import REAL_SAY_PICKED
from tests.harness import event_entry, run_backup, seed_monitor, write_committed_version, write_rule
from tests.vaults import FORWARD, forward_chain, put_list, write_version

pytestmark = pytest.mark.unit


@pytest.fixture(autouse=True)
def _fast(poll_fast, monkeypatch):
	# conftest.py leaves this line out of what every other test's restores say
	if REAL_SAY_PICKED is not None:
		monkeypatch.setattr(rv, 'say_picked', REAL_SAY_PICKED)
	return poll_fast


def epoch(text):
	return rv.datetime.datetime.strptime(text, rv.VAULT_TIMESTAMP_FORMAT).timestamp()


def shown_at(text):
	return rv.show_time(epoch(text))


def write(job, rel, content):
	path = os.path.join(job.monitor, rel)
	os.makedirs(os.path.dirname(path), exist_ok=True)
	with open(path, 'w', encoding='utf-8') as f:
		f.write(content)


def backup(job, *entries, **kwargs):
	return run_backup(job, OrderedDict(event_entry(job, *entry) for entry in entries), **kwargs)


def versions(job):
	return rv.list_versions(job.job_vault)


def command(capsys, tmp_path, *argv):
	'''(exit code, stdout, stderr) of a command on the job's rule file.'''
	capsys.readouterr()
	code = rv.run_command([*argv, '--rule', str(tmp_path / 'rule.tsv'), '--state_dir', str(tmp_path / 'state')])
	captured = capsys.readouterr()
	return code, captured.out, captured.err


def restored(capsys, tmp_path, path, *how):
	'''The text that a restore of the file at path gives, picked by how, or its exit code and what it said.'''
	out = tmp_path / f'out{len(os.listdir(tmp_path))}'
	out.mkdir()
	code, _, err = command(capsys, tmp_path, 'restore', path, str(out), *how)
	return (out / os.path.basename(path)).read_text() if code == 0 else (code, err)


SUNDAY, MONDAY, TUESDAY, THURSDAY, FRIDAY = [f'2021-01-{day:02}_10-00-00_+0000' for day in (3, 4, 5, 7, 8)]
MINUTE = 60


def dated(version, text, after=0):
	'''Give version's change list the time text, and seconds more.'''
	when = epoch(text) + after
	os.utime(version.change_list, (when, when))


def a_backup_cut_on_monday_and_finished_on_thursday(job):
	'''V5 of Sunday, V6 begun on Monday and finished on Thursday, V7 of Friday, each with its own copy of a.txt; the others' backups took 20 s.'''
	for number, begun in ((5, SUNDAY), (6, MONDAY), (7, FRIDAY)):
		write_committed_version(job, number, {'a.txt': f'v{number}'}, timestamp=begun, current=False, rows=[('a.txt', 'modify', None)])
	five, six, seven = versions(job)
	dated(five, SUNDAY, 20)
	dated(six, THURSDAY)
	dated(seven, FRIDAY, 20)
	write_rule(job)


def times(job):
	return [version.timestamp for version in versions(job)]


def test_a_version_is_of_the_time_its_backup_ended(job, tmp_path, capsys):
	a_backup_cut_on_monday_and_finished_on_thursday(job)
	assert times(job) == [epoch(SUNDAY) + 20, epoch(THURSDAY), epoch(FRIDAY) + 20]
	path = f'{job.monitor}/a.txt'
	# on Tuesday what V6 holds was not there yet
	assert restored(capsys, tmp_path, path, '--at', TUESDAY) == 'v5'
	assert restored(capsys, tmp_path, path, '--at', f'2021-01-07_{THURSDAY.partition("_")[2]}') == 'v6'
	code, out, err = command(capsys, tmp_path, 'history', path)
	assert (code, err) == (0, '')
	assert out.splitlines()[1:] == [f'V7  {shown_at(FRIDAY)}  modified  2 B', f'V6  {shown_at(THURSDAY)} (begun {shown_at(MONDAY)})  modified  2 B', f'V5  {shown_at(SUNDAY)}  oldest kept copy  2 B']
	view = json.loads(command(capsys, tmp_path, 'status', '--json')[1])['jobs'][0]
	assert (view['last_backup'], view['oldest_backup']) == (epoch(FRIDAY) + 20, epoch(SUNDAY) + 20)


def test_the_time_in_a_version_folders_name_names_that_version(job, tmp_path, capsys):
	# as a person reads it in ls, though the version's backup ended days later
	a_backup_cut_on_monday_and_finished_on_thursday(job)
	assert restored(capsys, tmp_path, f'{job.monitor}/a.txt', '--at', MONDAY) == 'v6'


@pytest.mark.parametrize('copied', ['whole', 'before_v7'])
def test_a_vault_copied_without_its_times_reads_by_its_folders(copied, job):
	a_backup_cut_on_monday_and_finished_on_thursday(job)
	*older, newest = versions(job)
	# cp -r gives every list the time of the copy, later than the folder of the next version
	for version in older + [newest] if copied == 'whole' else older:
		dated(version, FRIDAY, 9 * MINUTE)
	assert times(job) == [epoch(SUNDAY), epoch(MONDAY), epoch(FRIDAY)]
	if copied == 'before_v7':
		# what the daemon makes after the copy tells its times again from the second version on
		write_committed_version(job, 8, {'a.txt': 'v8'}, timestamp='2021-01-09_10-00-00_+0000', current=False)
		dated(versions(job)[-1], '2021-01-09_10-00-00_+0000', 20)
		assert times(job) == [epoch(SUNDAY), epoch(MONDAY), epoch(FRIDAY), epoch('2021-01-09_10-00-00_+0000') + 20]


def test_a_list_that_tells_no_time_leaves_its_version_the_folders(job, monkeypatch):
	a_backup_cut_on_monday_and_finished_on_thursday(job)
	five, six, seven = versions(job)
	# earlier than the folder, as a clock set back leaves it: neither its version nor the next is dated by a list
	dated(six, SUNDAY)
	assert times(job) == [epoch(SUNDAY) + 20, epoch(MONDAY), epoch(FRIDAY)]
	dated(six, THURSDAY)
	real = os.lstat
	def lstat(path, *args, **kwargs):
		if path == six.change_list:
			raise OSError(5, 'Input/output error', path)
		return real(path, *args, **kwargs)
	monkeypatch.setattr(os, 'lstat', lstat)
	assert times(job) == [epoch(SUNDAY) + 20, epoch(MONDAY), epoch(FRIDAY)]


def test_a_commit_leaves_the_list_of_the_version_before_its_time(job):
	# it renames that list where its version's size changes, and writes none anew: the times of a real job's versions are told
	seed_monitor(job, {'a.txt': 'a', 'big.txt': 'b' * 100_000})
	run_backup(job)
	for text in ('a1', 'a2'):
		write(job, 'a.txt', text)
		if text == 'a2':
			before = versions(job)[1]
			os.utime(before.change_list, (before.begun, before.begun))
		backup(job, ('a.txt', 'modify'))
	zero, one, two = versions(job)
	assert one.change_list != before.change_list and one.timestamp == one.begun
	assert zero.begun <= zero.timestamp <= one.begun and two.timestamp >= two.begun
	assert two.timestamp == int(os.lstat(two.change_list).st_mtime)


class Terminal(io.StringIO):
	'''A stream that says it is a terminal.'''
	def isatty(self):
		return True


def picked(capsys, tmp_path, monkeypatch, path, typed):
	'''(the text restored, or None, and what stderr said) of a restore of path that asks for the version and is answered typed.'''
	out = tmp_path / f'out{len(os.listdir(tmp_path))}'
	out.mkdir()
	monkeypatch.setattr(sys, 'stdin', Terminal(typed))
	code, _, err = command(capsys, tmp_path, 'restore', path, str(out))
	return (out / os.path.basename(path)).read_text() if code == 0 else None, err


def test_a_time_as_history_prints_it_takes_the_version_it_stands_beside(job, tmp_path, capsys):
	for number, begun in ((6, MONDAY), (7, FRIDAY)):
		write_committed_version(job, number, {'a.txt': f'v{number}'}, timestamp=begun, current=False)
	six, seven = versions(job)
	dated(six, MONDAY, 20)
	# 37 seconds past the minute that history prints
	dated(seven, FRIDAY, 37)
	write_rule(job)
	path = f'{job.monitor}/a.txt'
	printed = command(capsys, tmp_path, 'history', path)[1].splitlines()[1].split('  ')
	assert printed[0] == 'V7'
	assert restored(capsys, tmp_path, path, '--at', printed[1]) == 'v7'
	assert restored(capsys, tmp_path, path, '--at', f'{printed[1]}:36') == 'v6'
	assert rv.parse_at_time('2021-01-02 03:04') == rv.parse_at_time('2021-01-02T03:04') == rv.parse_at_time('2021-01-02 03:04:59')
	assert rv.parse_at_time('2021-01-02') == rv.parse_at_time('2021-01-02 00:00:00')


def five_versions(job):
	'''V3 to V7, a day apart: a.txt is changed in V5 and V7, b.txt is in V3 and V4 alone.'''
	seed_monitor(job, {'a.txt': 'as in V3', 'b.txt': 'b', 'tick': ''})
	run_backup(job)
	for number in range(1, 8):
		if number in (5, 7):
			write(job, 'a.txt', f'as in V{number}')
		if number == 5:
			os.remove(f'{job.monitor}/b.txt')
		write(job, 'tick', str(number))
		backup(job, ('tick', 'modify'), *([('a.txt', 'modify')] if number in (5, 7) else []), *([('b.txt', 'delete')] if number == 5 else []), keep_n_versions=5)
	write_rule(job)
	assert [version.number for version in versions(job)] == [3, 4, 5, 6, 7]
	return f'{job.monitor}/a.txt'


@pytest.mark.parametrize('typed, text, said', [
	# a row number typed from habit is a version's number
	('5\n', 'as in V5', 'Restoring V5 of '), ('V5\n', 'as in V5', 'Restoring V5 of '), (' v7 \n', 'as in V7', 'Restoring V7 of '),
	# one that no row names holds the path all the same
	('4\n', 'as in V3', 'Restoring V4 of '),
	('1\n3\n', 'as in V3', 'V1 is not kept; the kept versions are V3-V7\n'), ('x\x1b\n3\n', 'as in V3', 'x\\x1b is no version: give its number as history has it, 7 or V7\n'),
	('q\n', None, 'Cancelled\n'), ('', None, 'Cancelled\n')])
def test_the_picker_takes_a_versions_own_number(typed, text, said, job, tmp_path, capsys, monkeypatch):
	path = five_versions(job)
	found, err = picked(capsys, tmp_path, monkeypatch, path, typed)
	assert found == text and said in err
	lines = err.splitlines()
	assert [line[:5] for line in lines[1:4]] == ['  V7 ', '  V5 ', '  V3 ']
	assert 'Restore which version? [V3 to V7, q to cancel] ' in err


def test_the_version_and_its_time_are_said_before_the_copy_whichever_way_it_is_picked(job, tmp_path, capsys, monkeypatch):
	path = five_versions(job)
	kept = {version.number: version for version in versions(job)}
	line = lambda number: f'Restoring V{number} of {rv.show_version_time(kept[number])}\n'
	real, copied = rv.restore_entry, []
	monkeypatch.setattr(rv, 'restore_entry', lambda *args, **kwargs: copied.append(capsys.readouterr().err) or real(*args, **kwargs))
	for how, number in ((('--version', 'V6'), 6), (('--version', '3'), 3), (('--at', '2100-01-01'), 7)):
		restored(capsys, tmp_path, path, *how)
		assert copied.pop() == line(number)
	picked(capsys, tmp_path, monkeypatch, path, '5\n')
	assert copied.pop().endswith(line(5))
	# one version that differs is taken with no question
	picked(capsys, tmp_path, monkeypatch, f'{job.monitor}/b.txt', '')
	assert copied.pop() == f'The one version that differs: V3  {rv.show_version_time(kept[3])}  oldest kept copy  1 B\n' + line(3)


def test_a_time_at_which_the_path_was_gone_says_so(job, tmp_path, capsys, monkeypatch):
	five_versions(job)
	four, five, six, seven = versions(job)[1:]
	said = []
	monkeypatch.setattr(rv, 'print', lambda *args, **kwargs: said.append(args[0]) if 'does not hold' in args[0] else print(*args, **kwargs), raising=False)
	path = f'{job.monitor}/b.txt'
	assert restored(capsys, tmp_path, path, '--at', '2100-01-01') == 'b'
	assert said == [f'V7 of {rv.show_version_time(seven)} does not hold that path: V4 of {rv.show_version_time(four)} is the newest from 2100-01-01 or before that does']
	# the versions after the time asked for have no say, nor has a version picked by its number
	said.clear()
	assert restored(capsys, tmp_path, path, '--version', '4') == 'b' and said == []


def test_a_version_whose_time_is_before_an_older_ones_is_named(job, tmp_path, capsys):
	# the clock said 2020 as V6 was made, days after V5
	for number, begun in ((5, SUNDAY), (6, '2020-01-01_00-03-00_+0000'), (7, FRIDAY)):
		write_committed_version(job, number, {'a.txt': f'v{number}'}, timestamp=begun, current=False)
		dated(versions(job)[-1], begun, 20)
	write_rule(job)
	path = f'{job.monitor}/a.txt'
	out = tmp_path / 'out'
	out.mkdir()
	code, _, err = command(capsys, tmp_path, 'restore', path, str(out), '--at', TUESDAY)
	assert code == 0 and (out / 'a.txt').read_text() == 'v6'
	five, six, _ = versions(job)
	assert err.splitlines()[0] == (f'V6 of {rv.show_version_time(six)} was made after V5 of {rv.show_version_time(five)}, so the clock was wrong when one of them was made: '
		'pick by --version where the other is meant')
	for how in (('--version', '6'), ('--at', FRIDAY + ' ')):
		(out / 'a.txt').unlink()
		assert 'clock' not in command(capsys, tmp_path, 'restore', path, str(out), *how)[2]


def looks(monkeypatch, names=('lstat', 'readlink', 'scandir', 'listdir')):
	'''How often each call of os was made, counted from now on: {name: the count}.'''
	made = dict.fromkeys(names, 0)
	def counting(name, real):
		def call(*args, **kwargs):
			made[name] += 1
			return real(*args, **kwargs)
		return call
	for name in names:
		monkeypatch.setattr(os, name, counting(name, getattr(os, name)))
	return made


@pytest.mark.parametrize('folds', [False, True], ids=['tells_cases_apart', 'folds'])
@pytest.mark.parametrize('what', ['held_since_the_first', 'none_holds', 'history_of_what_none_holds', 'refused'])
def test_a_history_looks_at_each_version_once_however_many_there_are(what, folds, tmp_path, monkeypatch):
	# each walk of an unchanged entry went up to the newest version again, and the vault was listed twice for each: 29 s for 1,000 versions
	count, vault = 100, str(tmp_path / 'job')
	forward_chain(vault, 0, count - 1, {'a/x': 'held'})
	for number in range(count):
		put_list(vault, number)
	kept = rv.list_versions(vault)
	assert len(kept) == count
	reading = rv.vault_reading(vault)._replace(listed={} if folds else None)
	made = looks(monkeypatch)
	if what == 'held_since_the_first':
		rows = rv.file_history(vault, kept, '/m', 'a/x', reading)
		assert [(row.version.number, row.event) for row in rows] == [(0, 'oldest')]
	elif what == 'none_holds':
		assert rv.path_kind(vault, kept, 'a/none', reading) is None
	elif what == 'history_of_what_none_holds':
		assert rv.file_history(vault, kept, '/m', 'a/none', reading) == []
	else:
		holds = lambda version: rv.read_walked(vault, version.name, 'a/x', reading).kind != 'missing' and version.number != 1
		with pytest.raises(rv.CommandError) as refused:
			rv.choose_version([], kept, holds, version=1)
		assert refused.value.message == 'V1 does not hold that path; the kept versions holding it are V0, V2-V99'
	# the listings are of the last version's folder and of the one below it, where names fold
	assert max(made.values()) < 12 * count and made['scandir'] + made['listdir'] <= (4 * count if folds else 0), made


def test_a_deep_folder_is_walked_once_not_once_an_entry(tmp_path, monkeypatch):
	# each entry had every folder above it looked at again, in each version on the way: 50 ms a file 1,000 folders down
	depth, files, vault = 60, 40, str(tmp_path / 'job')
	deep = '/'.join('d' * depth)
	# V2 holds the files; V1 leads to each of them from a folder of its own, V0 to the folder
	write_version(vault, 2, {f'{deep}/f{number}': str(number) for number in range(files)})
	write_version(vault, 1, {f'{deep}/f{number}': FORWARD for number in range(files)})
	write_version(vault, 0, {'d': FORWARD})
	made = looks(monkeypatch)
	for version in range(3):
		walked = dict(rv.iter_version_entries(vault, version, ''))
		assert len(walked) == 1 + depth + files
		assert {rel: read(entry.path) for rel, entry in walked.items() if entry.kind == 'file'} == {f'{deep}/f{number}': str(number) for number in range(files)}
	# a folder's own way is walked for it, and once more for each version its entries lead to
	assert made['lstat'] < 3 * (depth * depth + 6 * files), made


def test_an_entry_below_a_folder_that_cannot_be_read_is_told_so(tmp_path, monkeypatch):
	# the way to the folder in the version that its entries lead to is kept, its error too
	vault = str(tmp_path / 'job')
	write_version(vault, 1, {'d/a': FORWARD, 'd/b': FORWARD, 'd/own': 'o'})
	newest = write_version(vault, 2, {'d/a': 'a', 'd/b': 'b'})
	real = os.lstat
	def lstat(path, *args, **kwargs):
		if path == os.path.join(newest, 'd'):
			raise OSError(5, 'Input/output error', path)
		return real(path, *args, **kwargs)
	monkeypatch.setattr(os, 'lstat', lstat)
	found = {rel: (entry.kind, entry.detail) for rel, entry in rv.iter_version_entries(vault, 1, 'd')}
	why = f"[Errno 5] Input/output error: '{newest}/d'"
	assert found == {'d': ('folder', ''), 'd/a': ('unreadable', why), 'd/b': ('unreadable', why), 'd/own': ('file', '')}


def read(path):
	with open(path, encoding='utf-8') as f:
		return f.read()
