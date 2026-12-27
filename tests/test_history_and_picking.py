'''
Round 0.56.7: a person finds the version they mean by the time they remember, picks it by its own number, and is told the truth where something cannot be read or was never there.
'''
import json
import os
from collections import OrderedDict

import pytest

import reverberator as rv
from tests.harness import event_entry, run_backup, seed_monitor, write_committed_version, write_rule

pytestmark = pytest.mark.unit


@pytest.fixture(autouse=True)
def _fast(poll_fast):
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
