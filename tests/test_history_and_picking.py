'''
Round 0.56.7: a person finds the version they mean by the time they remember, picks it by its own number, and is told the truth where something cannot be read or was never there.
'''
import ast
import io
import json
import os
import subprocess
import sys
import tempfile
import time
from collections import OrderedDict

import pytest

import reverberator as rv
from tests.conftest import REAL_SAY_PICKED
from tests.harness import create_job, event_entry, rule_row, run_backup, seed_monitor, write_committed_version, write_rule
from tests.test_r_scan import root_records  # noqa: F401 (a fixture)
from tests.vault_oracle import forward_text
from tests.vaults import FORWARD, Link, forward_chain, put_list, version_name, write_version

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


def test_an_empty_list_tells_no_time(job):
	a_backup_cut_on_monday_and_finished_on_thursday(job)
	# made by hand, as the daemon's own refusal says to for a list that is lost: its time is when it was made, which dated the newest version by it
	open(versions(job)[-1].change_list, 'w').close()
	assert times(job) == [epoch(SUNDAY) + 20, epoch(THURSDAY), epoch(FRIDAY)]


def test_an_empty_list_has_no_say_about_the_version_after_it(job, tmp_path, capsys):
	a_backup_cut_on_monday_and_finished_on_thursday(job)
	five, six, seven = versions(job)
	# V5's list made by hand: V6, the first backup after it, was read by its folder's time, and Tuesday gave it out
	open(five.change_list, 'w').close()
	assert times(job) == [epoch(SUNDAY), epoch(THURSDAY), epoch(FRIDAY) + 20]
	assert restored(capsys, tmp_path, f'{job.monitor}/a.txt', '--at', TUESDAY) == 'v5'
	# nor does it vouch for one: in a vault copied without its times, the version after it still reads by its folder's
	with open(five.change_list, 'w', encoding='utf-8') as f:
		f.write('rows')
	dated(five, FRIDAY, 9 * MINUTE)
	open(six.change_list, 'w').close()
	dated(seven, FRIDAY, 9 * MINUTE)
	assert times(job) == [epoch(SUNDAY), epoch(MONDAY), epoch(FRIDAY)]


def test_a_commit_leaves_the_list_of_the_version_before_its_time(job):
	# it renames that list where its version's size changes, and writes none anew: the times of a real job's versions are told
	seed_monitor(job, {'a.txt': 'a', 'big.txt': 'b' * 100_000})
	run_backup(job)
	for text in ('a1', 'a2'):
		write(job, 'a.txt', text)
		if text == 'a2':
			before = versions(job)[1]
			# a time that is neither the folder's nor now: the second after V1 was begun, and V2 is begun later than that
			os.utime(before.change_list, (before.begun + 1, before.begun + 1))
			time.sleep(2)
		backup(job, ('a.txt', 'modify'))
	zero, one, two = versions(job)
	assert one.change_list != before.change_list and one.timestamp == one.begun + 1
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


@pytest.fixture
def eastern(monkeypatch):
	'''Local time as in New York, for this test alone.'''
	with monkeypatch.context() as patched:
		patched.setenv('TZ', 'EST5EDT,M3.2.0,M11.1.0')
		time.tzset()
		yield
	time.tzset()


def test_a_time_in_the_hour_that_never_comes_is_read_by_the_clock_that_ran_on(job, tmp_path, capsys, eastern):
	# 02:30 of that night is 03:30 once the clock has gone on an hour: V1, made at 03:10, is from before it
	for number, begun in ((0, '2021-03-14_01-10-00_-0500'), (1, '2021-03-14_03-10-00_-0400')):
		write_committed_version(job, number, {'a.txt': f'v{number}'}, timestamp=begun, current=False)
		dated(versions(job)[-1], begun, 30)
	write_rule(job)
	assert restored(capsys, tmp_path, f'{job.monitor}/a.txt', '--at', '2021-03-14 02:30') == 'v1'


def test_a_time_in_the_hour_that_comes_twice_is_the_later_one(job, tmp_path, capsys, eastern):
	# as history prints it for a version of the second one, it took the version before, with no word
	for number, begun in ((0, '2021-11-07_01-10-00_-0400'), (1, '2021-11-07_01-30-00_-0500')):
		write_committed_version(job, number, {'a.txt': f'v{number}'}, timestamp=begun, current=False)
		dated(versions(job)[-1], begun, 30)
	write_rule(job)
	path = f'{job.monitor}/a.txt'
	printed = command(capsys, tmp_path, 'history', path)[1].splitlines()[1].split('  ')
	assert printed[:2] == ['V1', '2021-11-07 01:30']
	assert restored(capsys, tmp_path, path, '--at', printed[1]) == 'v1'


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


def test_a_time_at_the_end_of_the_calendar_is_read(job, tmp_path, capsys):
	# the date that scripts write for "for ever" was refused as no time
	five_versions(job)
	assert restored(capsys, tmp_path, f'{job.monitor}/a.txt', '--at', '9999-12-31') == 'as in V7'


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


@pytest.mark.parametrize('typed', ['q\n', ''], ids=['q', 'end_of_input'])
def test_a_cancelled_pick_ends_the_command_before_the_restore_lock(typed, job, tmp_path, capsys, monkeypatch):
	path = five_versions(job)
	real, locked = rv.command_restore_locks, []
	monkeypatch.setattr(rv, 'command_restore_locks', lambda *args: locked.append(args) or real(*args))
	monkeypatch.setattr(sys, 'stdin', Terminal(typed))
	out = tmp_path / 'back'
	out.mkdir()
	code, stdout, err = command(capsys, tmp_path, 'restore', path, str(out))
	assert (code, stdout, locked, os.listdir(out)) == (rv.EXIT_COMMAND_FAILED, '', [], []) and err.endswith('q to cancel] Cancelled\n') and err.count('Cancelled') == 1, err


def test_an_empty_answer_at_the_picker_asks_again(job, tmp_path, capsys, monkeypatch):
	path = five_versions(job)
	found, err = picked(capsys, tmp_path, monkeypatch, path, '\n  \n5\n')
	# it said ` is no version: give its number`, a sentence about nothing
	assert found == 'as in V5' and 'is no version' not in err and err.count('Restore which version?') == 3, err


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


@pytest.mark.parametrize('answer', ['y', 'n'])
def test_the_question_about_a_whole_job_in_place_names_the_version_and_its_time(answer, job, tmp_path, capsys, monkeypatch, root_records):
	emptied(job)
	when = rv.show_version_time(versions(job)[2])
	monkeypatch.setattr(sys, 'stdin', Terminal(f'{answer}\n'))
	code, _, err = command(capsys, tmp_path, 'restore', job.monitor, '--in-place', '--version', '5')
	assert code == (0 if answer == 'y' else rv.EXIT_COMMAND_FAILED) and err.startswith(f'Restoring the whole job into {job.monitor} from V5 of {when}, on '), err
	# and the line of every restore follows the yes, once
	assert err.endswith('Continue? [y/N] ' + (f'Restoring V5 of {when}\n' if answer == 'y' else 'Cancelled\n')) and err.count('Restoring V') == (answer == 'y'), err


def emptied(job):
	'''five_versions() with the monitored folder emptied, as a whole job restored in place needs it.'''
	five_versions(job)
	for name in os.listdir(job.monitor):
		os.remove(f'{job.monitor}/{name}')


def test_the_marker_of_another_version_refuses_a_whole_job_in_place_before_the_question(job, tmp_path, capsys, monkeypatch):
	# it said `Restoring V6`, the free space and `Continue? [y/N]`, and refused after the yes
	emptied(job)
	with monkeypatch.context() as patched:
		patched.setattr(rv, 'copy_command', lambda source, dest: ['false'])
		assert command(capsys, tmp_path, 'restore', job.monitor, '--in-place', '--version', '5', '--yes')[0] == 1
	monkeypatch.setattr(sys, 'stdin', Terminal('y\n'))
	code, _, err = command(capsys, tmp_path, 'restore', job.monitor, '--in-place', '--version', '6')
	assert code == rv.EXIT_USAGE and err.startswith(f'{job.monitor} holds the unfinished restore of '), err


@pytest.mark.parametrize('rel', ['d/x', 'd'], ids=['a_file', 'a_folder'])
def test_a_restore_in_place_says_the_version_and_its_time(rel, job, tmp_path, capsys):
	seed_monitor(job, {'d/x': 'x'})
	run_backup(job)
	write_rule(job)
	code, _, err = command(capsys, tmp_path, 'restore', f'{job.monitor}/{rel}', '--in-place', '--version', '0')
	assert code == 0 and err.count(f'Restoring V0 of {rv.show_version_time(versions(job)[0])}\n') == 1, err


def test_a_time_at_which_the_path_was_gone_says_so(job, tmp_path, capsys, monkeypatch):
	five_versions(job)
	four, five, six, seven = versions(job)[1:]
	said = []
	monkeypatch.setattr(rv, 'print', lambda *args, **kwargs: said.append(args[0]) if 'does not hold' in args[0] else print(*args, **kwargs), raising=False)
	path = f'{job.monitor}/b.txt'
	assert restored(capsys, tmp_path, path, '--at', '2100-01-01') == 'b'
	assert said == [f'V7 of {rv.show_version_time(seven)} does not hold that path: V4 of {rv.show_version_time(four)} is the newest from 2100-01-01 or before that does']
	# a version picked by its number has no say
	said.clear()
	assert restored(capsys, tmp_path, path, '--version', '4') == 'b' and said == []


def test_a_version_after_the_time_asked_for_has_no_say(job, tmp_path, capsys):
	# V5, without b.txt, is of a later day than the one asked about: --at takes V4 and says nothing of V5
	for number, day in ((4, SUNDAY), (5, TUESDAY), (6, FRIDAY)):
		write_committed_version(job, number, {'a.txt': 'a'} | ({'b.txt': 'b'} if number == 4 else {}), timestamp=day, current=False)
		dated(versions(job)[-1], day, 20)
	write_rule(job)
	out = tmp_path / 'out'
	out.mkdir()
	code, _, err = command(capsys, tmp_path, 'restore', f'{job.monitor}/b.txt', str(out), '--at', MONDAY)
	assert (code, err) == (0, f'Restoring V4 of {rv.show_version_time(versions(job)[0])}\n')


def test_the_time_in_a_folders_name_is_that_version_where_a_clock_was_set_back(job, tmp_path, capsys):
	# the clock said 2020 as V6 was made, days after V5: by the times alone V6 is the newest from V5's time or before, and the way out that the reference gives took it
	for number, begun in ((5, SUNDAY), (6, '2020-01-01_00-03-00_+0000'), (7, FRIDAY)):
		write_committed_version(job, number, {'a.txt': f'v{number}'}, timestamp=begun, current=False)
		dated(versions(job)[-1], begun, 20)
	write_rule(job)
	path = f'{job.monitor}/a.txt'
	assert restored(capsys, tmp_path, path, '--at', SUNDAY) == 'v5'
	out = tmp_path / 'out'
	out.mkdir()
	code, _, err = command(capsys, tmp_path, 'restore', path, str(out), '--at', TUESDAY)
	# by times it is V6, and no line about a clock stands at this restore of a sound version, or at any later one
	assert code == 0 and (out / 'a.txt').read_text() == 'v6' and err == f'Restoring V6 of {rv.show_version_time(versions(job)[1])}\n'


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


def test_nothing_is_looked_for_through_a_users_link(tmp_path):
	# d is a folder in V0, whose f leads on, and in V1 a user's link to a folder outside the vault: the walk of what V0 holds went on through it
	(tmp_path / 'outside').mkdir()
	(tmp_path / 'outside' / 'f').write_text('not of the vault')
	vault = str(tmp_path / 'job')
	write_version(vault, 1, {'d': Link(str(tmp_path / 'outside'))})
	write_version(vault, 0, {'d/f': FORWARD})
	assert {rel: entry.kind for rel, entry in rv.iter_version_entries(vault, 0, '')} == {'': 'folder', 'd': 'folder', 'd/f': 'missing'}


def test_a_walk_that_goes_on_by_one_read_before_keeps_the_names_its_links_give(tmp_path):
	# a link that 0.56.4 wrote on a vault that folds names leads on to an entry in other letters, and here it is one version further down than V0, which leads to it by its folder
	vault = str(tmp_path / 'job')
	write_version(vault, 2, {'d/x': 'held'})
	write_version(vault, 1, {'d/X': Link(forward_text('d/X', version_name(2)))})
	write_version(vault, 0, {'d': FORWARD})
	reading = rv.VaultReading(None, None, {}, None, None, {})
	held = lambda number, reading: rv.name_held(vault, rv.read_walked(vault, version_name(number), 'd/X', reading), 'd/X', reading)
	# from the newest down, as a history walks, and V0 by itself
	assert [held(1, reading), held(0, reading), held(0, reading._replace(last={}))] == ['d/X'] * 3


def read(path):
	with open(path, encoding='utf-8') as f:
		return f.read()


def test_an_entry_that_cannot_be_read_is_told_so_not_as_a_change(job, tmp_path, capsys, monkeypatch):
	# V2 holds a copy of its own that no look reaches: it and the version after it read as changed, exit 0, no word
	seed_monitor(job, {'a.txt': '0', 'k': 'k'})
	run_backup(job)
	for number in range(1, 5):
		write(job, 'k', f'k{number}')
		if number in (1, 3):
			write(job, 'a.txt', f'{number}' * number)
		backup(job, ('k', 'modify'), *([('a.txt', 'modify')] if number in (1, 3) else []))
	write_rule(job)
	kept = versions(job)
	path, lost = f'{job.monitor}/a.txt', os.path.join(kept[2].path, 'a.txt')
	assert not os.path.islink(lost)
	real = os.lstat
	def lstat(path, *args, **kwargs):
		if path == lost:
			raise OSError(5, 'Input/output error', path)
		return real(path, *args, **kwargs)
	monkeypatch.setattr(os, 'lstat', lstat)
	code, out, err = command(capsys, tmp_path, 'history', path)
	why = f"[Errno 5] Input/output error: '{lost}'"
	# V1 leads to the same entry, so it is no other one: only its own row says something of it
	assert [line.split('  ', 2)[::2] for line in out.splitlines()[1:]] == [['V3', 'modified  3 B'], ['V1', f'cannot be read in the vault: {why}'], ['V0', 'oldest kept copy  1 B']]
	# V1 leads there: what it holds cannot be read either
	assert (code, err) == (1, f'Warning: what V2 holds of {path} cannot be read: {why} (and 1 more)\n')
	# two that lead to one place that cannot be read are one there, and one that holds the file elsewhere is not the same as it
	landed = lambda number: rv.walk_folder(job.job_vault, kept[number].name, 'a.txt')
	assert rv.same_landing(landed(2), landed(1)) is True and rv.same_landing(landed(3), landed(2)) is False
	# and a folder's history says so, too
	monkeypatch.setattr(os, 'lstat', lambda path, *args, **kwargs: lstat(lost) if path == kept[2].path else real(path, *args, **kwargs))
	assert command(capsys, tmp_path, 'history', job.monitor)[::2][0] == 1


@pytest.mark.parametrize('listed', ['by_this_release', 'by_an_older_one'])
def test_a_file_unlinked_and_made_again_is_modified(listed, job, tmp_path, capsys):
	# as git pull, tar and many editors replace one. This release's lists say so themselves; those made before it have a create row for it, by which history tells the file, and a folder's counts are the list's rows
	if listed == 'by_this_release':
		seed_monitor(job, {'d/a.txt': 'one'})
		run_backup(job)
		os.remove(f'{job.monitor}/d/a.txt')
		write(job, 'd/a.txt', 'another')
		write(job, 'd/new.txt', 'new')
		backup(job, ('d/a.txt', 'create'), ('d/new.txt', 'create'))
	else:
		write_committed_version(job, 0, {'d/a.txt': 'one'}, timestamp='2021-01-03_10-00-00_+0000', current=False)
		write_committed_version(job, 1, {'d/a.txt': 'another', 'd/new.txt': 'new'}, timestamp='2021-01-04_10-00-00_+0000', current=False, rows=[('d/a.txt', 'create', None), ('d/new.txt', 'create', None)])
	write_rule(job)
	rows, folder = (['modify', 'create'], '1 created, 1 modified, 0 deleted') if listed == 'by_this_release' else (['create', 'create'], '2 created, 0 modified, 0 deleted')
	assert [row.event for row in rv.iter_change_list(versions(job)[1].change_list)] == rows
	said = lambda rel: command(capsys, tmp_path, 'history', f'{job.monitor}/{rel}')[1].splitlines()[1].split('  ', 2)[2]
	assert (said('d/a.txt'), said('d/new.txt'), said('d')) == ('modified  7 B', 'created  3 B', folder)


@pytest.mark.parametrize('before', ['a_file', 'a_folder'])
def test_a_folders_own_creation_row_reads_created(before, job, tmp_path, capsys):
	write_committed_version(job, 0, {'d': 'a file'} if before == 'a_file' else {'d/y': 'y'}, timestamp='2021-01-03_10-00-00_+0000', current=False)
	write_committed_version(job, 1, {'d/x': 'x'}, timestamp='2021-01-04_10-00-00_+0000', current=False, rows=[('d', 'delete', None), ('d/', 'create', None), ('d/x', 'create', None)])
	write_rule(job)
	out = command(capsys, tmp_path, 'history', f'{job.monitor}/d')[1]
	assert out.splitlines()[1].split('  ', 2)[2].startswith('created; 1 created'), out


def test_a_path_through_a_link_of_the_tree_is_told_where_the_link_leads(job, tmp_path, capsys):
	seed_monitor(job, {'releases/5/app/x.py': 'x', 'other/y': 'y'})
	os.symlink('releases/5', f'{job.monitor}/current')
	os.symlink(f'{job.monitor}/current', f'{job.monitor}/other/way')
	os.symlink(str(tmp_path / 'elsewhere'), f'{job.monitor}/away')
	run_backup(job)
	write_rule(job)
	asked = f'{job.monitor}/current/app/x.py'
	why = f'no kept version holds {asked}: {job.monitor}/current is a link, which is backed up as one; ask for {job.monitor}/releases/5/app/x.py, where it leads, if a job backs that up\n'
	code, out, err = command(capsys, tmp_path, 'history', asked)
	assert (code, out.split('\n', 1)[1], err) == (0, why, '')
	assert restored(capsys, tmp_path, asked, '--version', '0') == (rv.EXIT_USAGE, why)
	assert f'ask for {job.monitor}/current/app, where it leads' in command(capsys, tmp_path, 'history', f'{job.monitor}/other/way/app')[1]
	# where no job holds what the link leads to, nothing else would say that it is in no version
	assert command(capsys, tmp_path, 'history', f'{job.monitor}/away/x')[1].split('\n', 1)[1].startswith(f'no kept version holds {job.monitor}/away/x: ')
	# the link itself, and what is nowhere, are told as ever
	assert 'oldest kept copy' in command(capsys, tmp_path, 'history', f'{job.monitor}/current')[1]
	assert command(capsys, tmp_path, 'history', f'{job.monitor}/releases/5/none')[1].endswith('none was never backed up\n')


def two_jobs(tmp_path, own, others, name='a.jpg'):
	'''Two jobs, `home` over the folder home/ and `sub` over the folder sub, in one rule file; each with a backup of what its folder holds.'''
	home = create_job(str(tmp_path / 'one'), 'home')
	sub = create_job(str(tmp_path / 'two'), 'sub')._replace(monitor=others)
	seed_monitor(home, {'k': 'k'})
	os.makedirs(others, exist_ok=True)
	write(sub, name, 'of sub')
	if own:
		os.symlink(others, own)
	run_backup(home)
	run_backup(sub)
	home = home._replace(rule_path=str(tmp_path / 'rule.tsv'))
	write_rule(home, extra_rows=[rule_row(sub)])
	return home, sub


def test_a_path_through_ones_own_link_into_another_jobs_folder_is_asked_of_that_job(tmp_path, capsys):
	# home/photos is a link of one's own to a disk of its own, which another job backs up: the first job answered, that it never was
	photos = str(tmp_path / 'one' / 'monitor' / 'photos')
	home, sub = two_jobs(tmp_path, photos, str(tmp_path / 'disk'))
	assert photos.startswith(home.monitor + '/')
	code, out, err = command(capsys, tmp_path, 'history', f'{photos}/a.jpg')
	assert out.splitlines()[0] == f'job sub, vault {sub.job_vault}' and 'oldest kept copy' in out
	assert (code, err) == (0, f'{photos}/a.jpg lies in the folder of job home too: for what that one keeps of it, --job home photos/a.jpg\n')
	assert restored(capsys, tmp_path, f'{photos}/a.jpg', '--version', '0') == 'of sub'
	# the link itself is an entry of the first job, and so is what a name of a job asks for
	assert command(capsys, tmp_path, 'history', photos)[1].splitlines()[0] == f'job home, vault {home.job_vault}'
	assert command(capsys, tmp_path, 'history', '--job', 'home', 'photos/a.jpg')[1].splitlines()[0] == f'job home, vault {home.job_vault}'


def test_the_words_for_another_job_go_by_where_a_link_leads(tmp_path, capsys):
	# home/alias leads into home/sub, which sub backs up too: the words named home's path through the link, which home refuses
	monitor = tmp_path / 'one' / 'monitor'
	home, sub = two_jobs(tmp_path, str(monitor / 'alias'), str(monitor / 'sub'))
	path = f'{monitor}/alias/a.jpg'
	code, out, err = command(capsys, tmp_path, 'history', path)
	assert out.splitlines()[0] == f'job sub, vault {sub.job_vault}'
	assert (code, err) == (0, f'{monitor}/sub/a.jpg lies in the folder of job home too: for what that one keeps of it, --job home sub/a.jpg\n')
	assert 'oldest kept copy' in command(capsys, tmp_path, 'history', '--job', 'home', 'sub/a.jpg')[1]


def test_another_job_that_holds_the_path_is_named(tmp_path, capsys):
	# a job added over a folder that another one backs up hides that one's versions
	home, sub = two_jobs(tmp_path, None, str(tmp_path / 'one' / 'monitor' / '-sub'))
	path = f'{sub.monitor}/a.jpg'
	line = f'{path} lies in the folder of job home too: for what that one keeps of it, --job home ./-sub/a.jpg\n'
	assert command(capsys, tmp_path, 'history', path)[::2] == (0, line)
	out = tmp_path / 'out'
	out.mkdir()
	assert command(capsys, tmp_path, 'restore', path, str(out), '--version', '0')[2].startswith(line)
	assert command(capsys, tmp_path, 'history', sub.monitor)[2].endswith('--job home ./-sub\n')
	# the words lead there
	assert command(capsys, tmp_path, 'history', '--job', 'home', './-sub/a.jpg')[::2] == (0, '')
	assert command(capsys, tmp_path, 'history', f'{home.monitor}/k')[2] == ''


def test_a_path_that_no_kept_version_holds_is_not_said_to_be_never_backed_up(job, tmp_path, capsys):
	five_versions(job)
	oldest = versions(job)[0]
	path = f'{job.monitor}/gone'
	said = f'no kept version holds {path}: the oldest is V3 of {rv.show_version_time(oldest)}\n'
	assert command(capsys, tmp_path, 'history', path)[1].split('\n', 1)[1] == said
	assert restored(capsys, tmp_path, path) == (rv.EXIT_USAGE, said)
	for version in versions(job):
		os.remove(version.change_list)
	assert f'no kept version holds {path}: there is none in {job.job_vault}\n' in command(capsys, tmp_path, 'history', path)[1]


def test_a_machine_with_no_rule_file_is_told_what_one_holds(job, tmp_path, capsys):
	code, _, err = command_without_rules(capsys, tmp_path, 'history', job.monitor)
	assert code == rv.EXIT_USAGE and rv.RULE_FILE_HOLDS in err and '--rule PATH' in err
	seed_monitor(job, {'a.txt': 'a'})
	run_backup(job)
	rows = f'{job.job_name}\t{job.monitor}\t{job.vault}\n'
	# a row on the first line is the header
	(tmp_path / 'rule.tsv').write_text(rows)
	code, _, err = command(capsys, tmp_path, 'history', job.monitor)
	assert code == rv.EXIT_USAGE and rv.RULE_FILE_HOLDS in err
	# and a file as it is told is enough
	(tmp_path / 'rule.tsv').write_text('anything\n' + rows)
	assert restored(capsys, tmp_path, f'{job.monitor}/a.txt', '--version', '0') == 'a'
	first = read(versions(job)[0].change_list).split('\0')[0]
	assert first == f'path under "{job.monitor}"'


def command_without_rules(capsys, tmp_path, *argv):
	capsys.readouterr()
	code = rv.run_command([*argv, '--state_dir', str(tmp_path / 'state')])
	captured = capsys.readouterr()
	return code, captured.out, captured.err


def test_a_version_whose_folder_cannot_be_looked_at_is_kept_and_says_why(job, tmp_path, capsys, monkeypatch):
	five_versions(job)
	kept = versions(job)
	real = os.lstat
	def lstat(path, *args, **kwargs):
		if path == kept[1].path:
			raise OSError(5, 'Input/output error', path)
		return real(path, *args, **kwargs)
	monkeypatch.setattr(os, 'lstat', lstat)
	assert [version.number for version in versions(job)] == [3, 4, 5, 6, 7]
	path = f'{job.monitor}/b.txt'
	code, err = restored(capsys, tmp_path, path, '--version', '4')
	assert code == rv.EXIT_COMMAND_FAILED and 'not kept' not in err
	code, out, err = command(capsys, tmp_path, 'history', path)
	assert code == 1 and f'cannot be read in the vault: [Errno 5] Input/output error: \'{kept[1].path}\'' in out and 'what V4 holds' in err


def test_a_hand_over_that_ends_between_the_two_looks_shows_its_version(job, monkeypatch):
	# the listing met V7 between its two renames, and the look at what is without its folder came after the second
	five_versions(job)
	newest = versions(job)[-1]
	os.rename(newest.path, newest.path + '.away')
	real = rv.version_without_folder
	def looking(job_vault):
		os.rename(newest.path + '.away', newest.path)
		return real(job_vault)
	monkeypatch.setattr(rv, 'version_without_folder', looking)
	monkeypatch.setattr(rv, 'backup_is_running', lambda *args: True)
	assert [version.number for version in rv.versions_of_a_batch(job.job_vault, job.job_name)] == [3, 4, 5, 6, 7]


@pytest.mark.parametrize('error', ['EIO', 'gone'])
def test_a_change_list_that_cannot_be_read_says_nothing_and_stops_nothing(error, job, tmp_path, capsys, monkeypatch):
	# one bad block in V5's list, and history ended there and the picker did not open: `The vault ... cannot be read`
	path = five_versions(job)
	five = versions(job)[2]
	real = rv.iter_change_list
	def rows(change_list):
		if change_list == five.change_list:
			raise OSError(5, 'Input/output error', change_list) if error == 'EIO' else FileNotFoundError(2, 'No such file or directory', change_list)
		return real(change_list)
	monkeypatch.setattr(rv, 'iter_change_list', rows)
	why = '[Errno 5] Input/output error' if error == 'EIO' else '[Errno 2] No such file or directory'
	code, out, err = command(capsys, tmp_path, 'history', path)
	# the walks tell that V5 holds another one
	assert [line.split('  ', 2)[::2] for line in out.splitlines()[1:]] == [['V7', 'modified  8 B'], ['V5', 'changed  8 B'], ['V3', 'oldest kept copy  8 B']]
	assert (code, err) == (1, f"Warning: the change list of V5 cannot be read, so a move in it shows as a delete and a create: {why}: '{five.change_list}'\n")
	code, out, err = command(capsys, tmp_path, 'history', job.monitor)
	assert (code, [line.split('  ', 2)[2] for line in out.splitlines() if line.startswith('V5')]) == (1, ['what changed, if anything, cannot be told: its change list is empty, or cannot be read'])
	found, err = picked(capsys, tmp_path, monkeypatch, path, '5\n')
	assert found == 'as in V5' and '\n  V5  ' in err


def test_a_version_whose_change_list_is_empty_is_offered_when_a_folder_is_restored(job, tmp_path, capsys, monkeypatch):
	# FAILS: neither V1 nor a word of it, and V0, "The one version that differs", was taken with no question, though V1 added d/b. A person makes that empty file, as the refusal of a lost
	# list says, so history stays quiet, exit 0
	seed_monitor(job, {'d/a': 'a', 'tick': '0'})
	run_backup(job)
	write(job, 'd/b', 'b')
	backup(job, ('d/b', 'create'))
	write(job, 'tick', '2')
	backup(job, ('tick', 'modify'))
	write_rule(job)
	open(versions(job)[1].change_list, 'w').close()
	untold = 'what changed, if anything, cannot be told: its change list is empty, or cannot be read'
	lines = lambda out: [line.split('  ', 2)[::2] for line in out.splitlines()[1:]]
	code, out, err = command(capsys, tmp_path, 'history', f'{job.monitor}/d', '--files')
	assert (code, err, lines(out)) == (0, '', [['V1', untold], ['V0', 'oldest kept copy']])
	code, out, err = command(capsys, tmp_path, 'history', job.monitor)
	assert (code, err, lines(out)) == (0, '', [['V2', '0 created, 1 modified, 0 deleted'], ['V1', untold], ['V0', 'oldest kept copy']])
	# a file is told by what the versions hold, as before
	code, out, err = command(capsys, tmp_path, 'history', f'{job.monitor}/d/b')
	assert (code, err, lines(out)) == (0, '', [['V1', 'created  1 B']])
	found, err = picked(capsys, tmp_path, monkeypatch, f'{job.monitor}/d/b', '')
	assert found == 'b' and err.splitlines()[0].startswith('The one version that differs: V1  ') and err.splitlines()[0].endswith('  created  1 B'), err
	out = tmp_path / 'back'
	out.mkdir()
	monkeypatch.setattr(sys, 'stdin', Terminal('1\n'))
	code, _, err = command(capsys, tmp_path, 'restore', f'{job.monitor}/d', str(out))
	assert (code, sorted(os.listdir(out / 'd'))) == (0, ['a', 'b']) and 'Restore which version? [V0 to V1, q to cancel] ' in err, err


def test_the_warning_says_how_many_more_could_not_be_read(job, tmp_path, capsys, monkeypatch):
	# the newest was named alone: V3 changed, with no word on why
	path = five_versions(job)
	lost = [version.change_list for version in versions(job)[1:3]]
	real = rv.iter_change_list
	def rows(change_list):
		if change_list in lost:
			raise OSError(5, 'Input/output error', change_list)
		return real(change_list)
	monkeypatch.setattr(rv, 'iter_change_list', rows)
	code, _, err = command(capsys, tmp_path, 'history', path)
	assert (code, err) == (1, f"Warning: the change list of V5 cannot be read, so a move in it shows as a delete and a create: [Errno 5] Input/output error: '{lost[1]}' (and 1 more)\n")


def an_unfinished_restore_of_v5(job, tmp_path, capsys, monkeypatch):
	'''Of the whole job, into the folder returned, every copy of it failed.'''
	five_versions(job)
	out = tmp_path / 'back'
	out.mkdir()
	with monkeypatch.context() as patched:
		patched.setattr(rv, 'copy_command', lambda source, dest: ['false'])
		assert command(capsys, tmp_path, 'restore', job.monitor, str(out), '--version', '5')[0] == 1
	return out


@pytest.mark.parametrize('how', ['again', 'accept', 'another_version', 'at_a_time', 'at_a_terminal'])
def test_the_same_restore_run_again_goes_on_with_the_version_its_marker_names(how, job, tmp_path, capsys, monkeypatch, root_records):
	# it asked for the version once more, and refused any other pick, though the marker names it
	out = an_unfinished_restore_of_v5(job, tmp_path, capsys, monkeypatch)
	top = out / os.path.basename(job.monitor)
	write(job, 'a.txt', 'as in V8')
	backup(job, ('a.txt', 'modify'))
	monkeypatch.setattr(sys, 'stdin', Terminal('8\n') if how == 'at_a_terminal' else None)
	code, _, err = command(capsys, tmp_path, 'restore', job.monitor, str(out), *{'accept': ['--accept'], 'another_version': ['--version', '6'], 'at_a_time': ['--at', '2100-01-01']}.get(how, []))
	if how in ('another_version', 'at_a_time'):
		# refused for the marker's version: no line says first that V6 is being restored
		assert code == rv.EXIT_USAGE and 'holds the unfinished restore of' in err and 'Restoring V' not in err, err
		return
	assert code == 0 and not (top / rv.RESTORE_MARKER_NAME).exists() and 'Restore which version?' not in err
	if how == 'accept':
		assert not (top / 'a.txt').exists() and err == ''
	else:
		assert read(top / 'a.txt') == 'as in V5' and err == f'Restoring V5 of {rv.show_version_time(versions(job)[2])}\n'


@pytest.mark.parametrize('made', [True, False], ids=['made_by_the_restore', 'not_made_by_it'])
def test_a_restore_whose_version_was_pruned_says_that_no_run_can_finish_it(made, job, tmp_path, capsys, monkeypatch):
	out = an_unfinished_restore_of_v5(job, tmp_path, capsys, monkeypatch)
	if not made:
		# as the marker of 0.55.1 has it, and one of a run into a folder that was there: not a folder to move aside
		marker = out / os.path.basename(job.monitor) / rv.RESTORE_MARKER_NAME
		record = json.loads(marker.read_text())
		del record['made']
		marker.write_text(json.dumps(record))
	for number in (8, 9, 10):
		write(job, 'tick', str(number))
		backup(job, ('tick', 'modify'), keep_n_versions=3)
	top = out / os.path.basename(job.monitor)
	for accept in ((), ('--accept',)):
		code, _, err = command(capsys, tmp_path, 'restore', job.monitor, str(out), *accept)
		way = f'Move {top} aside and restore it fresh' if made else 'Restore into a new folder instead'
		assert (code, err) == (rv.EXIT_USAGE, f'{top} holds the unfinished restore of V5, and no run can finish it: V5 is not kept; the kept versions are V8-V10. {way}\n')
	# as it says
	if made:
		top.rename(tmp_path / 'aside')
	else:
		out = tmp_path / 'new'
		out.mkdir()
	assert command(capsys, tmp_path, 'restore', job.monitor, str(out), '--version', '8')[0] == 0


@pytest.mark.parametrize('away', ['cut', 'disk'])
def test_a_restore_whose_version_is_only_away_is_not_said_to_be_past_finishing(away, job, tmp_path, capsys, monkeypatch):
	# `Move <target> aside` was said too of a version that a later scan, or a disk that comes back, gives back
	out = an_unfinished_restore_of_v5(job, tmp_path, capsys, monkeypatch)
	five = versions(job)[2]
	waiting = tempfile.mkdtemp(prefix=rv.WHOLE_LIST_FOLDER_PREFIX, dir=job.job_vault)
	os.rename(five.change_list, os.path.join(waiting, os.path.basename(five.change_list)))
	if away == 'disk':
		# the pool's warning alone says so: its list is as gone as one a disk took with it
		monkeypatch.setattr(rv, 'cut_backup_warning', lambda *args, **kwargs: None)
		monkeypatch.setattr(rv, 'vault_pool_warning', lambda *args: 'disk /mnt/disk1 of pool /mnt/pool is not mounted')
	code, _, err = command(capsys, tmp_path, 'restore', job.monitor, str(out))
	assert code == rv.EXIT_USAGE and err.endswith('V5 is not kept; the kept versions are V3-V4, V6-V7\n') and 'no run can finish' not in err and 'aside' not in err, err


def test_what_the_command_line_alone_tells_to_be_wrong_is_told_first(job, tmp_path, capsys, monkeypatch):
	path = five_versions(job)
	(tmp_path / 'a.txt').write_text('there')
	real, locked = rv.command_restore_locks, []
	monkeypatch.setattr(rv, 'command_restore_locks', lambda *args: locked.append(args) or real(*args))
	refused = lambda *how: command(capsys, tmp_path, 'restore', path, *how)[2]
	for how, said in ((('--version', '7', '--at', TUESDAY), 'Give --version or --at, not both\n'), (('--at', 'noon'), 'Cannot read the time noon: ')):
		assert refused(str(tmp_path), *how).startswith(said), how
	# then the target, and then a version that a running batch could still make, which is waited for
	assert refused(str(tmp_path), '--version', '1').startswith(f'{tmp_path}/a.txt already exists') and locked == []
	(tmp_path / 'out').mkdir()
	assert refused(str(tmp_path / 'out'), '--version', '1') == 'V1 is not kept; the kept versions are V3-V7\n' and len(locked) == 1


@pytest.mark.parametrize('argv', [('history', 'a.txt'), ('restore', 'a.txt', '/', '--version', '7'), ('restore', '{path}', '.', '--version', '7')])
def test_a_relative_path_in_a_folder_that_is_gone_is_told_so(argv, job, tmp_path, capsys, monkeypatch):
	path = five_versions(job)
	monkeypatch.chdir(tmp_path)
	os.mkdir('gone')
	os.chdir('gone')
	os.rmdir(tmp_path / 'gone')
	assert command(capsys, tmp_path, *(word.format(path=path) for word in argv)) == (rv.EXIT_USAGE, '', 'The folder this command runs in is gone: give whole paths\n')
	assert command(capsys, tmp_path, 'history', path)[0] == 0


def read_by_bash(words):
	'''The arguments bash reads in words, a piece of a command line as it was printed, as os.fsdecode() gives them.'''
	done = subprocess.run(['bash', '-c', f"printf '%s\\0' {words}"], capture_output=True, check=True)
	return os.fsdecode(done.stdout).split('\0')[:-1]


ODD_NAMES = ['tab\there', 'line\nend', 'a byte \udcff8', "it's\tone", 'back\\slash\t', '\x1b[31mred', 'é\udce9\u202e$x', '\r', '-x\ty', 'plain', 'two words', "it's", 'back\\slash', 'é']


@pytest.mark.parametrize('name', ODD_NAMES)
def test_a_name_in_a_printed_command_is_read_back_by_the_shell(name):
	word = rv.shell_word(name)
	# as it is printed: the line goes through shown(), or log_text(), whole
	assert rv.shown(word) == rv.log_text(word) == word
	assert read_by_bash(rv.shown(f'chmod 700 {word}')) == ['chmod', '700', name]


@pytest.mark.parametrize('name', ODD_NAMES)
def test_the_words_that_a_restore_prints_lead_to_the_place(name, tmp_path, capsys):
	# a tab was printed as \x09 within quotes, which names another file
	home, sub = two_jobs(tmp_path, None, str(tmp_path / 'one' / 'monitor' / 'sub'), name)
	err = command(capsys, tmp_path, 'history', f'{sub.monitor}/{name}')[2]
	words = read_by_bash(err.removesuffix('\n').rpartition(' keeps of it, ')[2])
	assert words == ['--job', 'home', f'sub/{name}']
	assert 'oldest kept copy' in command(capsys, tmp_path, 'history', *words)[1]


def test_every_printed_command_quotes_its_names_one_way():
	with open(rv.__file__, encoding='utf-8') as f:
		calls = [node for node in ast.walk(ast.parse(f.read())) if isinstance(node, ast.FunctionDef) and any(isinstance(sub, ast.Attribute) and sub.attr == 'quote' and getattr(sub.value, 'id', None) == 'shlex' for sub in ast.walk(node))]
	assert [node.name for node in calls] == ['shell_word']


@pytest.mark.parametrize('argv', [['history', '/m/a'], ['restore', '/m/a', '/out', '--version'], ['--threads', '2', 'rule.tsv']], ids=['history', 'restore', 'the_daemon'])
def test_a_usage_error_prints_what_was_typed_escaped(argv, capsys):
	# history /m/*, where two names match
	odd = 'b\x1b[31m\nreverberator job x\udcff'
	with pytest.raises(SystemExit) as ended:
		(rv.get_args if argv[0].startswith('-') else rv.get_command_args)(argv + [odd])
	err = capsys.readouterr().err
	assert ended.value.code == 2 and 'b\\x1b[31m\\x0areverberator job x\\xff' in err
	assert not [c for c in err if c != '\n' and not c.isprintable()] and not [line for line in err.splitlines() if line.startswith('reverberator job x')]


@pytest.mark.parametrize('what', ['file', 'folder'])
def test_a_readable_version_above_one_that_cannot_be_read_is_shown(what, job, tmp_path, capsys, monkeypatch):
	# b.txt has not changed since V0. V3 cannot be looked into, and V0 to V3 lead to it: V4 held it well and had no row, so the unreadable one was all that history and the picker showed
	seed_monitor(job, {'d/b.txt': 'my letter', 'k': 'k'})
	run_backup(job)
	for number in range(1, 7):
		write(job, 'k', f'k{number}')
		entries = [('k', 'modify')]
		if number == (4 if what == 'file' else 5):
			write(job, 'd/other', 'x')
			entries.append(('d/other', 'create'))
		backup(job, *entries)
	write_rule(job)
	three = versions(job)[3]
	closed = os.path.join(three.path, 'd') if what == 'file' else three.path
	real = os.lstat
	def lstat(path, *args, **kwargs):
		if str(path).startswith(closed + '/'):
			raise OSError(5, 'Input/output error', path)
		return real(path, *args, **kwargs)
	monkeypatch.setattr(os, 'lstat', lstat)
	path = f'{job.monitor}/d/b.txt' if what == 'file' else f'{job.monitor}/d'
	out = command(capsys, tmp_path, 'history', path)[1]
	rows = [line.split('  ', 2)[::2] for line in out.splitlines()[1:]]
	# the one place that cannot be read is told once, not once for each version that leads there
	why = f"cannot be read in the vault: [Errno 5] Input/output error: '{closed}{'/b.txt' if what == 'file' else '/d'}'"
	above = [['V4', 'held; what the version before it holds cannot be read  9 B']] if what == 'file' else [['V5', '1 created, 0 modified, 0 deleted'], ['V4', 'held; what the version before it holds cannot be read']]
	assert rows == above + [['V0', why]], out
	if what == 'file':
		# and the picker asks, where it took the unreadable one unasked
		monkeypatch.setattr(sys, 'stdin', Terminal('4\n'))
		(tmp_path / 'back').mkdir()
		code, _, err = command(capsys, tmp_path, 'restore', path, str(tmp_path / 'back'))
		assert code == 0 and 'Restore which version? [V0 to V4, q to cancel] ' in err, err
		assert read(tmp_path / 'back' / 'b.txt') == 'my letter'


@pytest.mark.parametrize('which', [1, 2], ids=['the_middle_one', 'the_newest'])
def test_a_folder_that_one_version_alone_cannot_give_has_its_row(which, job, tmp_path, capsys, monkeypatch):
	# each version holds d anew, as those that 0.55 converted do, so no version below leads to the one that cannot be read
	for number in range(3):
		write_committed_version(job, number, {'d/x': 'x'}, timestamp=f'2021-01-0{number + 3}_10-00-00_+0000', current=False)
	write_rule(job)
	lost, real = os.path.join(versions(job)[which].path, 'd'), os.lstat
	def lstat(path, *args, **kwargs):
		if path == lost:
			raise OSError(5, 'Input/output error', path)
		return real(path, *args, **kwargs)
	monkeypatch.setattr(os, 'lstat', lstat)
	rows = [line.split('  ', 2)[::2] for line in command(capsys, tmp_path, 'history', f'{job.monitor}/d')[1].splitlines()[1:]]
	above = [['V2', 'held; what the version before it holds cannot be read']] if which == 1 else []
	assert rows == above + [[f'V{which}', f"cannot be read in the vault: [Errno 5] Input/output error: '{lost}'"], ['V0', 'oldest kept copy']]


def test_a_link_turned_to_another_place_is_modified(job, tmp_path, capsys):
	# unlinked and made again, as ln -sfn does it, so the list has a create row for it
	for number, target in ((0, 'x'), (1, 'y')):
		top = write_committed_version(job, number, {}, timestamp=f'2021-01-0{number + 3}_10-00-00_+0000', current=False, rows=[('a', 'create', None)] if number else None)
		os.symlink(target, os.path.join(top, 'a'))
	write_rule(job)
	rows = [line.split('  ', 2)[::2] for line in command(capsys, tmp_path, 'history', f'{job.monitor}/a')[1].splitlines()[1:]]
	assert rows == [['V1', 'modified'], ['V0', 'oldest kept copy']]


@pytest.mark.parametrize('what', ['a_folder', 'unreadable'])
def test_a_row_over_what_is_not_known_to_hold_the_file_is_a_creation(what, job, tmp_path, capsys, monkeypatch):
	# a folder replaced by a file of its name read `modified`, and so did a file over a version that cannot be read
	write_committed_version(job, 0, {'a/x': 'in a folder'} if what == 'a_folder' else {'a': 'old'}, timestamp='2021-01-03_10-00-00_+0000', current=False)
	write_committed_version(job, 1, {'a': 'a file now'}, timestamp='2021-01-04_10-00-00_+0000', current=False, rows=([('a/', 'delete', None)] if what == 'a_folder' else []) + [('a', 'create', None)])
	write_rule(job)
	if what == 'unreadable':
		lost, real = os.path.join(versions(job)[0].path, 'a'), os.lstat
		def lstat(path, *args, **kwargs):
			if path == lost:
				raise OSError(5, 'Input/output error', path)
			return real(path, *args, **kwargs)
		monkeypatch.setattr(os, 'lstat', lstat)
	rows = command(capsys, tmp_path, 'history', f'{job.monitor}/a')[1].splitlines()[1:]
	assert rows[0].split('  ', 2)[2] == 'created  10 B', rows
