'''
A symlink of the monitored tree that has the form of the vault's own links (../V7--<time>/x), as an old version of a vault copied with cp -a holds them. A version holds it with ./ before it,
so it leads where it led and is never taken for one of the vault's: each version restores as it was made, link for link, and no version loses an entry to such a link. To have the name of a version before
it is made, most tests give every version folder the same time in its name (one_time()), as a machine that starts without a clock does.
'''
import errno
import os
import random
import shutil
import subprocess
from collections import OrderedDict

import pytest

import reverberator as rv
from tests import version_view_ground_truth as view_truth
from tests.harness import create_job, event_entry, run_backup, seed_monitor, write_rule
from tests.test_r_scan import root_records  # noqa: F401 (a fixture)
from tests.test_user_links import add_user_link, bump, command, fresh_job, latest, record_of
from tests.vault_oracle import forward_text, read_view, rows_match_vault, snapshot_tree

pytestmark = pytest.mark.unit

STAMP = '2030-01-01_00-00-00_-0800'
# the random jobs run this many seeds by default, some 10 seconds of them; REVERB_LINK_SWEEP=<n> runs n
SEEDS = int(os.environ.get('REVERB_LINK_SWEEP') or 12)


@pytest.fixture
def one_time(monkeypatch):
	'''Every version folder made has STAMP in its name.'''
	monkeypatch.setattr(rv, 'VAULT_TIMESTAMP_FORMAT', STAMP)
	rv.is_version_folder_name.cache_clear()
	yield
	rv.is_version_folder_name.cache_clear()


def forward(rel, number):
	'''The text of the vault's own link at rel to the version numbered number.'''
	return forward_text(rel, f'V{number}--{STAMP}')


def put(path, text):
	os.makedirs(os.path.dirname(path), exist_ok=True)
	with open(path, 'w') as f:
		f.write(text)


def links_of(top):
	'''{rel: text} of every link under top.'''
	return {os.path.relpath(os.path.join(at, name), top): os.readlink(os.path.join(at, name))
		for at, folders, files in os.walk(top) for name in folders + files if os.path.islink(os.path.join(at, name))}


def restored(tmp_path, capsys, path, number, no_record=False):
	'''
	The links that a restore of path from the version numbered number gives, asserted to exit 0 and to say nothing, or with no_record the one line of a whole job whose version has no record of the
	monitored folder to read: the stand-in pool's disks hold nothing of the version, and the record is read on the disks alone.
	'''
	dest = tmp_path / f'out-{number}-{len(os.listdir(tmp_path))}'
	dest.mkdir()
	code, _, err = command(tmp_path, capsys, 'restore', str(path), str(dest), '--version', str(number))
	said = 'WARNING .: its version has no record of the monitored folder that this user can read'
	assert code == 0 and (err.startswith(said) and err.count('\n') == 1 if no_record else not err), (number, err)
	return links_of(os.path.join(dest, os.path.basename(path)))


def partial_names(top):
	'''Every name under top that a copy is written under first.'''
	return [name for _, folders, files in os.walk(top) for name in folders + files if name.endswith(rv.PARTIAL_COPY_SUFFIX)]


def on_a_pool(job, fake_pool):
	for branch in fake_pool.add(job.vault, ['a', 'b']):
		os.makedirs(os.path.join(branch, job.job_name), exist_ok=True)


# --- each version as it was made ---


def test_an_old_version_copied_into_a_backed_up_folder_restores_as_it_was(tmp_path, capsys, root_records):
	# cp -a keeps the links of an older version as links (reference line 169), and the folder is backed up then
	(tmp_path / 'one').mkdir()
	(tmp_path / 'two').mkdir()
	first, second = create_job(str(tmp_path / 'one')), create_job(str(tmp_path / 'two'))
	seed_monitor(first, {'keep': '0', 'letters/a': 'a', 'b': 'b'})
	run_backup(first)
	bump(first, 1)
	subprocess.run(['cp', '-a', rv.list_versions(first.job_vault)[0].path + '/.', second.monitor], check=True)
	held = links_of(second.monitor)
	assert sorted(held) == ['b', 'letters']
	put(os.path.join(second.monitor, 'mine'), 'mine')
	run_backup(second)
	write_rule(second)
	assert restored(tmp_path / 'two', capsys, second.monitor, 0) == held
	bump(second, 1)
	for number in (0, 1):
		assert restored(tmp_path / 'two', capsys, second.monitor, number) == held


def test_every_version_restores_link_for_link_and_its_history_is_told(tmp_path, one_time, capsys, root_records):
	job = fresh_job(tmp_path)
	os.makedirs(os.path.join(job.monitor, 'copy/deep'))
	for number in range(1, 9):
		for rel in (f'copy/l{number}', f'copy/deep/l{number}', f't{number}'):
			os.symlink(forward(rel, number), os.path.join(job.monitor, rel))
		# a text that has the ./ of its own comes back with it, and one that only names a folder of that form is nothing special
		os.symlink('./' + forward(f'copy/d{number}', number), os.path.join(job.monitor, f'copy/d{number}'))
		os.symlink(f'../V{number}--{STAMP}', os.path.join(job.monitor, f'copy/n{number}'))
	run_backup(job)
	wanted = {1: links_of(job.monitor)}
	bump(job, 1)
	wanted[2] = links_of(job.monitor)
	for number in range(1, 9):
		os.unlink(os.path.join(job.monitor, f'copy/l{number}'))
	run_backup(job)
	wanted[3] = links_of(job.monitor)
	bump(job, 1)
	wanted[4] = links_of(job.monitor)
	assert [len(links) for links in wanted.values()] == [40, 40, 32, 32]
	write_rule(job)
	for number, links in wanted.items():
		assert restored(tmp_path, capsys, job.monitor, number) == links
	code, out, _ = command(tmp_path, capsys, 'history', os.path.join(job.monitor, 'copy/l2'))
	assert code == 0 and 'created' in out and 'deleted' in out, out


def test_a_vault_kept_in_a_backed_up_folder_leads_where_it_led_and_is_compared_as_it_is(tmp_path, capsys):
	job = fresh_job(tmp_path)
	put(os.path.join(job.monitor, 'old/V7--2020-01-03_00-00-00_-0800/a/x'), 'x')
	os.makedirs(os.path.join(job.monitor, 'old/V6--2020-01-02_00-00-00_-0800'))
	link, text = 'old/V6--2020-01-02_00-00-00_-0800/a', '../V7--2020-01-03_00-00-00_-0800/a'
	os.symlink(text, os.path.join(job.monitor, link))
	os.utime(os.path.join(job.monitor, link), ns=(5, 7), follow_symlinks=False)
	run_backup(job)
	bump(job, 1)
	# with plain tools, from the newest version and from the one before
	for version in rv.list_versions(job.job_vault)[1:]:
		with open(os.path.join(version.path, link, 'x')) as f:
			assert f.read() == 'x'
	assert os.readlink(os.path.join(latest(job).path, link)) == './' + text and os.lstat(os.path.join(latest(job).path, link)).st_mtime_ns == 7
	write_rule(job)
	for number in (1, 2):
		assert restored(tmp_path, capsys, os.path.join(job.monitor, 'old'), number) == {os.path.relpath(link, 'old'): text}
	assert os.lstat(next(tmp_path.glob('out-2-*')) / link).st_mtime_ns == 7
	# a comparison of the whole tree finds it as the vault holds it
	count = len(rv.list_versions(job.job_vault))
	run_backup(job)
	assert len(rv.list_versions(job.job_vault)) == count


@pytest.mark.parametrize('pool', [False, True])
def test_a_link_with_the_name_of_the_version_being_made_goes_into_the_version_before(tmp_path, one_time, fake_pool, pool):
	# a link gone and a folder made of its name, in one batch: the link is what the version before holds
	job = fresh_job(tmp_path)
	if pool:
		on_a_pool(job, fake_pool)
	os.symlink(forward('swap', 2), os.path.join(job.monitor, 'swap'))
	run_backup(job)
	os.unlink(os.path.join(job.monitor, 'swap'))
	os.mkdir(os.path.join(job.monitor, 'swap'))
	run_backup(job, OrderedDict([event_entry(job, 'swap', 'delete'), event_entry(job, 'swap/', 'create')]))
	versions = rv.list_versions(job.job_vault)
	assert [version.name for version in versions[1:]] == [f'V1--{STAMP}', f'V2--{STAMP}']
	assert read_view(job.job_vault, versions[1].name)['swap'].data == forward('swap', 2)
	assert read_view(job.job_vault, versions[2].name)['swap'].kind == 'd'
	# and the next start finds nothing to mend
	run_backup(job)
	assert len(rv.list_versions(job.job_vault)) == 3


def test_a_link_moved_with_its_folder_to_the_place_its_text_names(tmp_path, one_time, capsys):
	job = fresh_job(tmp_path)
	os.makedirs(os.path.join(job.monitor, 'd1/d2'))
	texts = {f'x{number}': forward(f'e/x{number}', number) for number in range(1, 9)}
	for name, text in texts.items():
		os.symlink(text, os.path.join(job.monitor, 'd1', name))
	run_backup(job)
	os.rename(os.path.join(job.monitor, 'd1'), os.path.join(job.monitor, 'e'))
	run_backup(job, OrderedDict([event_entry(job, 'e/', 'move', 'd1/')]))
	bump(job, 2)
	write_rule(job)
	assert restored(tmp_path, capsys, os.path.join(job.monitor, 'd1'), 1) == texts
	for number in (2, 3, 4):
		assert restored(tmp_path, capsys, os.path.join(job.monitor, 'e'), number) == texts


def test_a_file_that_is_a_link_by_the_time_cp_reads_it(tmp_path, one_time, monkeypatch):
	# the version has the file, as it was opened, and the next backup takes the link
	job = fresh_job(tmp_path)
	path = os.path.join(job.monitor, 'swap')
	put(path, 'a file')
	real, swapped = rv.copy_command, []
	def copy_command(source, dest):
		# after the last look at the file
		if source == path:
			swapped.append(source)
			os.unlink(path)
			os.symlink(forward('swap', 2), path)
		return real(source, dest)
	with monkeypatch.context() as patched:
		patched.setattr(rv, 'copy_command', copy_command)
		run_backup(job)
	assert swapped
	with open(os.path.join(latest(job).path, 'swap')) as f:
		assert latest(job).number == 1 and f.read() == 'a file'
	run_backup(job)
	bump(job, 1)
	versions = rv.list_versions(job.job_vault)
	entry = rv.resolve_version_entry(job.job_vault, versions[2].path, 'swap', job.monitor)
	assert len(versions) == 4 and (entry.kind, entry.detail) == ('symlink', forward('swap', 2))


@pytest.mark.parametrize('case', ['first', 'new', 'held', 'held, by events', 'held, on a pool'])
def test_a_file_that_is_a_folder_by_the_time_cp_reads_it(tmp_path, one_time, fake_pool, monkeypatch, capsys, root_records, case):
	# the version has the file, as it was opened, and the folder is left to the next backup, which takes it as one: cp would take all in it, by none of the rules for names, lengths and links
	job = create_job(str(tmp_path)) if case == 'first' else fresh_job(tmp_path)
	path = os.path.join(job.monitor, 'swap')
	if case.endswith('pool'):
		on_a_pool(job, fake_pool)
	put(path, 'a file')
	if case.startswith('held'):
		run_backup(job)
		put(path, 'a file changed')
	put(os.path.join(job.monitor, 'beside'), 'b')
	made = {'first': 0, 'new': 1}.get(case, 2)
	text = forward('swap/l', made + 1)
	entries = OrderedDict([event_entry(job, 'swap', 'modify'), event_entry(job, 'beside', 'create')]) if case.endswith('events') else None
	real, turned = rv.copy_command, []
	def copy_command(source, dest):
		# after the last look at the file
		if source == path and not turned:
			turned.append(source)
			os.unlink(path)
			os.mkdir(path)
			os.symlink(text, os.path.join(path, 'l'))
		return real(source, dest)
	with monkeypatch.context() as patched:
		patched.setattr(rv, 'copy_command', copy_command)
		run_backup(job, entries)
	assert turned and latest(job).number == made and rows_match_vault(job.job_vault) == []
	with open(os.path.join(latest(job).path, 'swap')) as f:
		assert f.read() == ('a file changed' if case.startswith('held') else 'a file')
	assert links_of(latest(job).path) == {}
	run_backup(job)
	assert latest(job).number == made + 1 and links_of(latest(job).path) == {'swap/l': './' + text} and rows_match_vault(job.job_vault) == []
	write_rule(job)
	for number in range(made + 2):
		assert restored(tmp_path, capsys, job.monitor, number, no_record=case.endswith('pool')) == ({'swap/l': text} if number == made + 1 else {})


# --- what stands in a batch's way ---


def no_text_so_long(monkeypatch):
	'''A text with ./ before it is one byte too long for the filesystem.'''
	real = os.symlink
	def symlink(text, *args, **kwargs):
		if text.startswith('./'):
			raise OSError(errno.ENAMETOOLONG, os.strerror(errno.ENAMETOOLONG), text)
		return real(text, *args, **kwargs)
	monkeypatch.setattr(os, 'symlink', symlink)


def test_a_text_that_the_two_bytes_make_too_long_is_left_out_with_its_line(tmp_path, one_time, monkeypatch, capsys):
	job = fresh_job(tmp_path)
	os.symlink(forward('long', 9), os.path.join(job.monitor, 'long'))
	put(os.path.join(job.monitor, 'beside'), 'b')
	no_text_so_long(monkeypatch)
	capsys.readouterr()
	run_backup(job)
	assert f'NOT BACKED UP: {os.path.join(job.monitor, "long")}: {rv.LINK_TOO_LONG}; left out of this version' in capsys.readouterr().out
	# nothing of it stays, not a partial copy either, nor a row
	assert sorted(os.listdir(latest(job).path)) == ['D', 'beside', 'keep'] and record_of(job, 'long') is None
	assert rows_match_vault(job.job_vault) == []


def test_a_batch_of_such_a_link_alone_makes_no_version(tmp_path, one_time, monkeypatch, capsys):
	job = fresh_job(tmp_path)
	os.symlink(forward('long', 9), os.path.join(job.monitor, 'long'))
	no_text_so_long(monkeypatch)
	capsys.readouterr()
	run_backup(job, OrderedDict([event_entry(job, 'long', 'create')]))
	assert f'NOT BACKED UP: {os.path.join(job.monitor, "long")}: {rv.LINK_TOO_LONG}; left out of this version' in capsys.readouterr().out
	assert len(rv.list_versions(job.job_vault)) == 1


def test_a_link_that_cannot_be_made_fails_the_attempt_and_the_next_one_takes_it(tmp_path, one_time, monkeypatch):
	job = fresh_job(tmp_path)
	path = os.path.join(job.monitor, 'l')
	os.symlink(forward('l', 1), path)
	real, failed = os.symlink, []
	def failing(text, at, *args, **kwargs):
		# the copy itself, not the link by which the vault is asked before it
		if at.startswith(rv.staging_path(job.job_vault)) and os.path.basename(at).isdigit() and not failed:
			failed.append(at)
			raise OSError(errno.EIO, os.strerror(errno.EIO), text, None, at)
		return real(text, at, *args, **kwargs)
	with monkeypatch.context() as patched:
		patched.setattr(os, 'symlink', failing)
		with pytest.raises(rv.JobFailure) as refused:
			run_backup(job)
	assert failed and refused.value.reason == f'copying {path} into the vault failed: Input/output error'
	assert len(rv.list_versions(job.job_vault)) == 1 and os.listdir(rv.staging_path(job.job_vault)) == []
	run_backup(job)
	versions = rv.list_versions(job.job_vault)
	assert len(versions) == 2 and links_of(versions[1].path) == {'l': './' + forward('l', 1)} and rows_match_vault(job.job_vault) == []


def test_only_sync_attributes_syncs_such_a_link_and_does_not_copy_it(tmp_path, one_time):
	job = fresh_job(tmp_path)
	add_user_link(job, 'l', forward('l', 5), only_sync_attributes=True)
	held = os.lstat(os.path.join(latest(job).path, 'l'))
	os.utime(os.path.join(job.monitor, 'l'), ns=(5, 7), follow_symlinks=False)
	run_backup(job, OrderedDict([event_entry(job, 'l', 'attrib')]), only_sync_attributes=True)
	now = os.lstat(os.path.join(latest(job).path, 'l'))
	assert latest(job).number == 2 and (now.st_ino, now.st_mtime_ns) == (held.st_ino, 7)


# --- a restore ---


def test_a_restore_run_again_keeps_the_links_it_gave(tmp_path, one_time):
	# a copy of the vault's link with the ./ taken off is what restoring it leaves, whatever its length
	vault_link, given, other = (str(tmp_path / name) for name in ('held', 'given', 'other'))
	os.symlink('./' + forward('l', 5), vault_link)
	os.symlink(forward('l', 5), given)
	os.symlink('./' + forward('l', 5), other)
	for path in (vault_link, given, other):
		os.utime(path, ns=(5, 7), follow_symlinks=False)
	assert rv.already_restored(vault_link, given) and not rv.already_restored(vault_link, other)


def test_a_link_that_cannot_be_given_back_is_that_entrys_failure(tmp_path, one_time, monkeypatch, capsys):
	job = fresh_job(tmp_path)
	add_user_link(job, 'd/l', forward('d/l', 5))
	write_rule(job)
	dest = tmp_path / 'out'
	dest.mkdir()
	real = os.symlink
	def symlink(text, path, *args, **kwargs):
		if str(path).startswith(str(dest)):
			raise OSError(errno.ENOSPC, os.strerror(errno.ENOSPC), text, None, path)
		return real(text, path, *args, **kwargs)
	with monkeypatch.context() as patched:
		patched.setattr(os, 'symlink', symlink)
		code, _, err = command(tmp_path, capsys, 'restore', os.path.join(job.monitor, 'd'), str(dest), '--version', '1')
	assert code != 0 and 'FAILED d/l: ' in err and 'No space left on device' in err and 'reading' not in err
	assert links_of(dest) == {}
	# a run of the same restore again finishes it
	code, _, err = command(tmp_path, capsys, 'restore', os.path.join(job.monitor, 'd'), str(dest), '--version', '1')
	assert (code, links_of(dest)) == (0, {'d/l': forward('d/l', 5)}), err


@pytest.mark.parametrize('what', ['d', 'd/l'])
def test_a_given_link_that_cannot_be_put_in_place_leaves_no_second_name(tmp_path, one_time, monkeypatch, capsys, what):
	job = fresh_job(tmp_path)
	add_user_link(job, 'd/l', forward('d/l', 5))
	write_rule(job)
	dest = tmp_path / 'out'
	dest.mkdir()
	real, failed = os.replace, []
	def replace(source, path, *args, **kwargs):
		# the link without the ./, made beside the copy, going in its place: the one rename between two such names
		if str(path).startswith(str(dest)) and str(path).endswith(rv.PARTIAL_COPY_SUFFIX):
			failed.append(path)
			raise OSError(errno.EIO, os.strerror(errno.EIO), source, None, path)
		return real(source, path, *args, **kwargs)
	with monkeypatch.context() as patched:
		patched.setattr(os, 'replace', replace)
		code, _, err = command(tmp_path, capsys, 'restore', os.path.join(job.monitor, what), str(dest), '--version', '1')
	assert failed and code != 0 and 'Input/output error' in err and partial_names(dest) == [] and links_of(dest) == {}
	code, _, err = command(tmp_path, capsys, 'restore', os.path.join(job.monitor, what), str(dest), '--version', '1')
	assert (code, links_of(dest)) == (0, {'d/l' if what == 'd' else 'l': forward('d/l', 5)}), err


@pytest.mark.parametrize('call', ['lchown', 'utime'])
def test_a_link_kept_and_given_back_where_its_owner_or_times_are_refused(tmp_path, one_time, monkeypatch, capsys, call):
	job = fresh_job(tmp_path)
	real, refused = getattr(os, call), []
	def refusing(path, *args, **kwargs):
		# the link as it is made in the vault's staging, and the one made anew at the target
		if str(path).startswith(rv.staging_path(job.job_vault)) or str(path).startswith(str(tmp_path)) and str(path).endswith(rv.PARTIAL_COPY_SUFFIX):
			refused.append(path)
			raise OSError(errno.EPERM, os.strerror(errno.EPERM), path)
		return real(path, *args, **kwargs)
	with monkeypatch.context() as patched:
		patched.setattr(os, call, refusing)
		capsys.readouterr()
		add_user_link(job, 'l', forward('l', 5))
		# a daemon that is not root says nothing of an owner, as cp
		what = {'lchown': 'its owner', 'utime': 'its times'}[call]
		assert (f'without all of its metadata: {what}: Operation not permitted' in capsys.readouterr().out) == (call == 'utime' or os.geteuid() == 0)
		write_rule(job)
		dest = tmp_path / 'out'
		dest.mkdir()
		code, out, err = command(tmp_path, capsys, 'restore', os.path.join(job.monitor, 'l'), str(dest), '--version', '1')
	assert len(refused) == 2 and (code, links_of(dest), partial_names(dest)) == (0, {'l': forward('l', 5)}, []), (out, err)
	assert links_of(latest(job).path) == {'l': './' + forward('l', 5)} and os.listdir(rv.staging_path(job.job_vault)) == []


# --- a vault of the release before ---


def test_links_kept_before_are_stored_anew_by_the_first_comparison(tmp_path, monkeypatch):
	# the links are another vault's, whose versions have other times in their names. V2 keeps them as the release before stored them, and lacks the one that names a V3, as V1 does, which leads to V2 for it
	# (docs/limitations.md, "A symlink like the vault's own that a version before 0.56.7 holds")
	job = fresh_job(tmp_path)
	texts = {f'l{number}': forward(f'l{number}', number) for number in range(1, 9)}
	for name, text in texts.items():
		os.symlink(text, os.path.join(job.monitor, name))
	with monkeypatch.context() as patched:
		patched.setattr(rv, 'stored_link_text', lambda text: text, raising=False)
		run_backup(job)
		bump(job, 1)
	run_backup(job)
	versions = rv.list_versions(job.job_vault)
	assert [version.number for version in versions] == [0, 1, 2, 3] and links_of(versions[3].path) == {name: './' + text for name, text in texts.items()}
	held = {version.number: [rv.resolve_version_entry(job.job_vault, version.path, name, job.monitor).detail for name in texts] for version in versions[1:]}
	assert held[3] == list(texts.values())
	assert [[name for name, text in zip(texts, held[number]) if text != texts[name]] for number in (1, 2)] == [['l3'], ['l3']]
	# once
	run_backup(job)
	assert latest(job).number == 3
	# what the ground truth found is of that link, and of the one that V1 lacked until V2 was there
	assert {line.partition(': ')[0].rpartition(':')[2] for line in view_truth.WRONG} <= {"'l2'", "'l3'"}
	view_truth.WRONG.clear()


# --- random jobs ---


def change(top, rng, turn):
	'''One random change of the tree at top, half of them of a link of that form that names its own place, another, or none.'''
	folders = [''] + [os.path.relpath(os.path.join(at, name), top) for at, names, _ in os.walk(top) for name in names if not os.path.islink(os.path.join(at, name))]
	entries = [os.path.relpath(os.path.join(at, name), top) for at, names, files in os.walk(top) for name in names + files]
	kind = rng.choice(['write', 'write', 'folder', 'link', 'link', 'link', 'link', 'link', 'remove', 'move', 'move', 'mode'])
	place = os.path.normpath(os.path.join(rng.choice(folders), rng.choice('abcdef')))
	path = os.path.join(top, place)
	if kind == 'remove' and entries:
		gone = os.path.join(top, rng.choice(entries))
		shutil.rmtree(gone) if os.path.isdir(gone) and not os.path.islink(gone) else os.remove(gone)
	elif kind == 'move' and entries:
		source = rng.choice(entries)
		if not os.path.lexists(path) and not (place + '/').startswith(source + '/'):
			os.rename(os.path.join(top, source), path)
	elif kind == 'mode' and entries:
		at = os.path.join(top, rng.choice(entries))
		if not os.path.islink(at):
			os.chmod(at, rng.choice([0o755, 0o700, 0o750]))
	elif not os.path.lexists(path):
		if kind == 'folder':
			os.mkdir(path)
		elif kind == 'link':
			aim = rng.choice([place, place, place, os.path.normpath(os.path.join(rng.choice(folders), rng.choice('abcdef')))])
			os.symlink(rng.choice(['a', '../b', './' * rng.randint(0, 2) + forward(aim, turn + rng.randint(1, 2))]), path)
		else:
			put(path, str(turn))
	elif os.path.isfile(path) and not os.path.islink(path):
		put(path, 'x' * (turn + 1))


def wrong_versions(job, wanted):
	'''The versions that hold another entry than wanted has of them ({number: snapshot_tree()}), or one that a walk of them finds missing.'''
	def texts(entries):
		return {rel: (entry.kind, entry.data) for rel, entry in entries.items() if rel}
	wrong = []
	for version in rv.list_versions(job.job_vault):
		view, tree = texts(read_view(job.job_vault, version.name)), texts(wanted[version.number])
		if view != tree:
			wrong.append((version.name, sorted(set(view.items()) ^ set(tree.items()), key=str)[:4]))
		missing = [rel for rel, walked in rv.iter_version_entries(job.job_vault, version.number, '') if walked.kind == 'missing']
		if missing:
			wrong.append((version.name, missing))
	return wrong


def placed(where, job, monkeypatch, fake_pool=None):
	if where != 'exchange':
		# mergerfs has no exchange either
		monkeypatch.setattr(rv, 'exchanged', lambda a, b: False)
	if where == 'pool':
		on_a_pool(job, fake_pool)


@pytest.mark.parametrize('where', ['exchange', 'two_renames', 'pool'])
@pytest.mark.parametrize('seed', range(SEEDS))
def test_random_jobs_read_right_in_every_version(job, one_time, monkeypatch, fake_pool, seed, where):
	placed(where, job, monkeypatch, fake_pool)
	rng, wanted = random.Random(seed), {}
	put(job.monitor + '/still', '1')
	for turn in range(10):
		for _ in range(rng.randint(2, 7)):
			change(job.monitor, rng, turn)
		run_backup(job)
		wanted[latest(job).number] = snapshot_tree(job.monitor)
	assert wrong_versions(job, wanted) == []


class Cut(BaseException):
	pass


@pytest.mark.parametrize('where', ['exchange', 'two_renames'])
@pytest.mark.parametrize('seed', range(SEEDS))
def test_random_jobs_cut_at_a_random_write_read_right_in_every_version(job, one_time, monkeypatch, seed, where):
	placed(where, job, monkeypatch)
	rng, wanted = random.Random(seed), {}
	put(job.monitor + '/still', '1')
	run_backup(job)
	wanted[0] = snapshot_tree(job.monitor)
	for turn in range(1, 9):
		for _ in range(rng.randint(2, 7)):
			change(job.monitor, rng, turn)
		put(job.monitor + '/tick', 'x' * turn)
		for _ in range(rng.choice([0, 1, 1, 2])):
			left = [rng.randint(1, 40)]
			def counted(real):
				def call(*args, **kwargs):
					if job.job_vault in f'{args[0]}{args[-1]}':
						left[0] -= 1
						if left[0] == 0:
							raise Cut()
					return real(*args, **kwargs)
				return call
			with monkeypatch.context() as patched:
				for name in ('rename', 'replace', 'symlink', 'link', 'unlink', 'mkdir', 'utime'):
					patched.setattr(os, name, counted(getattr(os, name)))
				try:
					run_backup(job)
				except Cut:
					pass
			rv.VAULTS_WITH_VERSIONS.clear()
		# the next start takes up what a cut left; one after the commit left nothing
		if turn not in [version.number for version in rv.list_versions(job.job_vault)]:
			run_backup(job)
		assert latest(job).number == turn
		wanted[turn] = snapshot_tree(job.monitor)
	assert wrong_versions(job, wanted) == []
	# what the check around each backup saw between a cut and the next start: an entry on its way, which that start put back, as every version reads right now
	view_truth.WRONG.clear()
