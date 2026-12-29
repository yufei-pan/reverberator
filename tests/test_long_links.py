'''
0.55.2: a source symlink whose text (or path) the vault's filesystem refuses as too long (on XFS, a text of 1,024 bytes
and up: ENAMETOOLONG) is left out of the version with a warning naming it, recorded as absent the way a delete is, so the
job keeps backing up; a restore of such a link to a filesystem that refuses it names it, finishes, and exits 1.

The refusal is made by a stand-in (of symlink(), by which a backup makes its copy, and of a restore's cp, in whose words
it says so), wherever the filesystem under the test takes the link. The
tests marked real put the long link on /dev/shm and the other side on the basetemp, and run where the basetemp refuses
it (an XFS basetemp).
'''
import errno
import os
import re
import shutil
import stat
import time
import uuid
from collections import OrderedDict

import pytest

import reverberator as rv
from tests.harness import committed_versions, create_job, event_entry, is_a_copy, probe_link, run_backup, seed_monitor, shm_held, write_rule
from tests.test_long_paths import slashed_by_the_target, target_reads

pytestmark = pytest.mark.unit

# a link text XFS refuses and ext4, f2fs and tmpfs take
LONG = 2000


@pytest.fixture(autouse=True)
def _fast(poll_fast):
	return poll_fast


def refuse_copies(monkeypatch, code, refused):
	'''Neither a backup nor a restore's cp makes a copy of a symlink whose text refused() says: code is the filesystem's answer. What a backup asks the vault by a link of its own is not refused.'''
	copy_command, real = rv.copy_command, os.symlink

	def refusing(source_path, dest_path):
		if os.path.islink(source_path) and refused(os.readlink(source_path)):
			return ['sh', '-c', f'echo "cp: cannot create symbolic link \'$1\': {os.strerror(code)}" >&2; exit 1', 'sh', dest_path]
		return copy_command(source_path, dest_path)

	def symlink(text, path, *args, **kwargs):
		if is_a_copy(path) and refused(os.fsdecode(text)):
			raise OSError(code, os.strerror(code), text, None, path)
		return real(text, path, *args, **kwargs)
	monkeypatch.setattr(rv, 'copy_command', refusing)
	monkeypatch.setattr(os, 'symlink', symlink)


def refuse(monkeypatch):
	'''No copy of a symlink with a text of 100 bytes and up is made, as a filesystem that cannot hold it says it.'''
	refuse_copies(monkeypatch, errno.ENAMETOOLONG, lambda text: len(text) >= 100)


def backup(job, *entries):
	return run_backup(job, OrderedDict(event_entry(job, *entry) for entry in entries))


def warned(text, path):
	return text.count(f'NOT BACKED UP: {path}: ')


def tracked(job, rel):
	manifest = rv.VaultManifest(job.job_vault)
	try:
		return manifest.lookup(rel) is not None
	finally:
		manifest.close()


def write(job, rel, content):
	with open(os.path.join(job.monitor, rel), 'w', encoding='utf-8') as f:
		f.write(content)


def read(path):
	with open(path, encoding='utf-8') as f:
		return f.read()


def test_a_backup_leaves_a_refused_link_out_and_commits_the_rest(job, monkeypatch, capsys):
	seed_monitor(job, {'a': 'a', 'd/b': 'b'})
	run_backup(job)
	refuse(monkeypatch)
	write(job, 'a', 'a2')
	write(job, 'd/c', 'c')
	link = os.path.join(job.monitor, 'd/l')
	os.symlink('t' * 100, link)
	capsys.readouterr()
	versions = backup(job, ('a', 'modify'), ('d/c', 'create'), ('d/l', 'create'))
	assert len(versions) == 2
	v1 = versions[-1]
	assert read(os.path.join(v1, 'a')) == 'a2' and read(os.path.join(v1, 'd/c')) == 'c' and read(os.path.join(v1, 'd/b')) == 'b'
	assert not os.path.lexists(os.path.join(v1, 'd/l'))
	assert not tracked(job, 'd/l') and tracked(job, 'd/c')
	out = capsys.readouterr()
	assert warned(out.out + out.err, link) == 1
	# the next batch that does not meet it says nothing of it
	write(job, 'a', 'a3')
	versions = backup(job, ('a', 'modify'))
	assert len(versions) == 3 and read(os.path.join(versions[-1], 'a')) == 'a3'
	out = capsys.readouterr()
	assert warned(out.out + out.err, link) == 0


def test_the_previous_version_keeps_its_own_link_of_that_name(job, monkeypatch, capsys):
	seed_monitor(job, {'a': 'a'})
	os.symlink('short', os.path.join(job.monitor, 'l'))
	versions = run_backup(job)
	assert os.readlink(os.path.join(versions[0], 'l')) == 'short'
	refuse(monkeypatch)
	link = os.path.join(job.monitor, 'l')
	os.remove(link)
	os.symlink('t' * 100, link)
	write(job, 'a', 'a2')
	capsys.readouterr()
	versions = backup(job, ('l', 'create'), ('a', 'modify'))
	assert len(versions) == 2
	v0, v1 = versions
	# gone from the new version as a delete takes it out; the version before keeps its link, browsable as it was
	assert not os.path.lexists(os.path.join(v1, 'l'))
	assert os.readlink(os.path.join(v0, 'l')) == 'short'
	assert read(os.path.join(v0, 'a')) == 'a' and read(os.path.join(v1, 'a')) == 'a2'
	assert not tracked(job, 'l')
	out = capsys.readouterr()
	assert warned(out.out + out.err, link) == 1


def test_a_full_comparison_meets_the_link_again_and_warns_again(job, monkeypatch, capsys):
	seed_monitor(job, {'a': 'a', 'd/b': 'b'})
	link = os.path.join(job.monitor, 'd/l')
	os.symlink('t' * 100, link)
	refuse(monkeypatch)
	capsys.readouterr()
	# the first backup copies the whole tree, the link left out
	versions = run_backup(job)
	assert len(versions) == 1 and not os.path.lexists(os.path.join(versions[0], 'd/l'))
	out = capsys.readouterr()
	assert warned(out.out + out.err, link) == 1
	write(job, 'a', 'a2')
	# a full comparison finds it untracked, meets it again, and the batch commits
	versions = run_backup(job)
	assert len(versions) == 2 and read(os.path.join(versions[-1], 'a')) == 'a2'
	assert not os.path.lexists(os.path.join(versions[-1], 'd/l')) and not tracked(job, 'd/l')
	out = capsys.readouterr()
	assert warned(out.out + out.err, link) == 1


def test_a_regular_file_the_vault_refuses_still_fails_the_batch(job, monkeypatch):
	seed_monitor(job, {'a': 'a'})
	run_backup(job)
	copy_command = rv.copy_command
	monkeypatch.setattr(rv, 'copy_command', lambda source, dest: ['sh', '-c', 'echo "cp: cannot create regular file \'$1\': File name too long" >&2; exit 1', 'sh', dest]
		if source.endswith('/f') else copy_command(source, dest))
	write(job, 'f', 'f')
	with pytest.raises(rv.JobFailure):
		backup(job, ('f', 'create'))


def restore(job, capsys, path, *extra):
	capsys.readouterr()
	code = rv.run_command(['restore', path, *extra, '--rule', job.rule_path, '--state_dir', os.path.join(job.root, 'state')])
	captured = capsys.readouterr()
	return code, captured.out, captured.err


def failed_lines(stdout):
	return [line for line in stdout.splitlines() if line.startswith('FAILED')]


def check_folder_restore(job, capsys, out, link_rel):
	code, stdout, err = restore(job, capsys, f'{job.monitor}/proj', out, '--version', '0')
	target = os.path.join(out, 'proj')
	assert code == rv.EXIT_COMMAND_FAILED
	failed = failed_lines(stdout)
	assert len(failed) == 1 and failed[0].startswith(f'FAILED {link_rel}: ') and "cannot hold a link that long" in failed[0]
	assert 'run the same restore again' not in stdout + err
	# finished: everything else restored, the folders handed over and the marker gone
	assert read(os.path.join(target, 'a')) == 'a' and read(os.path.join(target, 'sub/b')) == 'b'
	assert not os.path.lexists(os.path.join(target, os.path.relpath(link_rel, 'proj')))
	assert not os.path.lexists(os.path.join(target, rv.RESTORE_MARKER_NAME))
	held = os.lstat(os.path.join(rv.list_versions(job.job_vault)[0].path, 'proj'))
	assert stat.S_IMODE(os.lstat(target).st_mode) == stat.S_IMODE(held.st_mode) != 0o700
	assert [name for name in os.listdir(os.path.join(target, 'sub')) if name.endswith(rv.PARTIAL_COPY_SUFFIX)] == []


def check_file_restore(job, capsys, out, link_rel):
	code, stdout, err = restore(job, capsys, os.path.join(job.monitor, link_rel), out, '--version', '0')
	assert code == rv.EXIT_COMMAND_FAILED
	failed = failed_lines(stdout)
	assert len(failed) == 1 and failed[0].startswith(f'FAILED {link_rel}: ') and "cannot hold a link that long" in failed[0]
	# nothing put there
	assert os.listdir(out) == []


def backed_up_project(job, text):
	seed_monitor(job, {'proj/a': 'a', 'proj/sub/b': 'b'})
	os.chmod(os.path.join(job.monitor, 'proj'), 0o755)
	os.symlink(text, os.path.join(job.monitor, 'proj/sub/l'))
	run_backup(job)
	write_rule(job)


def test_a_folder_restore_of_a_refused_link_finishes_without_it(job, tmp_path, capsys, monkeypatch):
	backed_up_project(job, 't' * 100)
	refuse(monkeypatch)
	out = tmp_path / 'out'
	out.mkdir()
	check_folder_restore(job, capsys, str(out), 'proj/sub/l')


def test_a_file_restore_of_a_refused_link_puts_nothing_there(job, tmp_path, capsys, monkeypatch):
	backed_up_project(job, 't' * 100)
	refuse(monkeypatch)
	out = tmp_path / 'out'
	out.mkdir()
	check_file_restore(job, capsys, str(out), 'proj/sub/l')


def test_a_refused_link_beside_another_failure_holds_the_target_for_a_run_again(job, tmp_path, capsys, monkeypatch):
	backed_up_project(job, 't' * 100)
	refuse(monkeypatch)
	copy_command = rv.copy_command
	monkeypatch.setattr(rv, 'copy_command', lambda source, dest: ['false'] if source.endswith('/a') else copy_command(source, dest))
	out = tmp_path / 'out'
	out.mkdir()
	code, stdout, _ = restore(job, capsys, f'{job.monitor}/proj', str(out), '--version', '0')
	assert code == rv.EXIT_COMMAND_FAILED
	target = os.path.join(str(out), 'proj')
	assert os.path.lexists(os.path.join(target, rv.RESTORE_MARKER_NAME))
	# the run again is offered for the one it can fix
	assert '1 failed: run the same restore again' in stdout
	monkeypatch.setattr(rv, 'copy_command', copy_command)
	code, stdout, _ = restore(job, capsys, f'{job.monitor}/proj', str(out), '--version', '0')
	assert code == rv.EXIT_COMMAND_FAILED and len(failed_lines(stdout)) == 1
	assert not os.path.lexists(os.path.join(target, rv.RESTORE_MARKER_NAME)) and read(os.path.join(target, 'a')) == 'a'


@pytest.fixture
def shm(tmp_path):
	'''A folder on /dev/shm that takes a LONG link while the basetemp refuses it, removed after; else the test is skipped.'''
	if probe_link(str(tmp_path), LONG) is not None:
		pytest.skip(f'the basetemp takes a link text of {LONG} bytes: the refusal is a fake here')
	if not os.path.isdir('/dev/shm'):
		pytest.skip('no /dev/shm')
	folder = os.path.join('/dev/shm', f'reverb-long-links-{uuid.uuid4().hex}')
	with shm_held():
		os.mkdir(folder)
		try:
			if probe_link(folder, LONG) is None:
				pytest.skip(f'/dev/shm refuses a link text of {LONG} bytes')
			yield folder
		finally:
			shutil.rmtree(folder)


def test_real_a_backup_to_a_vault_that_refuses_the_link_leaves_it_out(job, shm, capsys):
	job = job._replace(monitor=os.path.join(shm, 'monitor'))
	seed_monitor(job, {'a': 'a', 'd/b': 'b'})
	link = os.path.join(job.monitor, 'd/l')
	os.symlink('t' * LONG, link)
	capsys.readouterr()
	versions = run_backup(job)
	write(job, 'a', 'a2')
	versions = run_backup(job)
	assert len(versions) == 2 and read(os.path.join(versions[-1], 'a')) == 'a2'
	assert not any(os.path.lexists(os.path.join(version, 'd/l')) for version in versions)
	out = capsys.readouterr()
	assert warned(out.out + out.err, link) == 2


def test_real_a_restore_to_a_filesystem_that_refuses_the_link_finishes(shm, tmp_path, capsys):
	job = create_job(shm)
	backed_up_project(job, 't' * LONG)
	out = tmp_path / 'out'
	out.mkdir()
	check_folder_restore(job, capsys, str(out), 'proj/sub/l')
	files = tmp_path / 'files'
	files.mkdir()
	check_file_restore(job, capsys, str(files), 'proj/sub/l')


def vaults_form(length):
	'''A link text of length bytes that has the form of the vault's own links, which a version holds with ./ before it.'''
	text = ('../V2--2021-01-01_00-00-00_-0800/' + 'x/' * length)[:length - 1] + 'y'
	assert len(text) == length and rv.stored_link_text(text) == './' + text
	return text


@pytest.mark.parametrize('typed', ['proj', 'proj/sub/l'], ids=['in a folder', 'alone'])
def test_a_link_of_the_vaults_own_form_is_made_without_what_the_vault_holds_before_it(job, tmp_path, capsys, monkeypatch, typed):
	# FAILS on 0.56.7: "the target's filesystem cannot hold a link that long", exit 1, for a text that the filesystem takes and that the vault holds with two bytes more. cp is refused the longer one; the link is made by the text it had,
	# with its owner and times. A refused link of another text stays refused
	text = vaults_form(200)
	backed_up_project(job, text)
	held = os.path.join(rv.list_versions(job.job_vault)[0].path, 'proj/sub/l')
	os.utime(held, ns=(5, 7), follow_symlinks=False)
	refuse(monkeypatch)
	out = tmp_path / 'out'
	out.mkdir()
	code, stdout, err = restore(job, capsys, f'{job.monitor}/{typed}', str(out), '--version', '0')
	link = os.path.join(str(out), 'l' if typed != 'proj' else 'proj/sub/l')
	assert (code, os.readlink(link), os.lstat(link).st_mtime_ns) == (0, text, 7), (stdout, err)
	assert not [name for name in os.listdir(os.path.dirname(link)) if name.endswith(rv.PARTIAL_COPY_SUFFIX)]


@pytest.mark.parametrize('length', [1021, 1022, 1023, 1024])
def test_real_a_link_of_the_vaults_own_form_comes_back_at_each_length_that_the_target_takes(shm, tmp_path, capsys, length):
	# FAILS on 0.56.7 at 1,022 and 1,023 bytes, onto XFS
	taken = probe_link(str(tmp_path), length) is not None
	job, text = create_job(shm), vaults_form(length)
	backed_up_project(job, text)
	out = tmp_path / 'out'
	out.mkdir()
	if taken:
		code, stdout, err = restore(job, capsys, f'{job.monitor}/proj', str(out), '--version', '0')
		assert (code, os.readlink(os.path.join(str(out), 'proj/sub/l'))) == (0, text), (stdout, err)
	else:
		check_folder_restore(job, capsys, str(out), 'proj/sub/l')


@pytest.mark.parametrize('typed', ['proj', 'proj/sub/l'], ids=['in a folder', 'alone'])
def test_a_link_that_begins_with_a_dot_slash_of_its_own_keeps_it(job, tmp_path, capsys, monkeypatch, typed):
	# the vault holds ./ before the link's own ./ and vault form. cp is refused the longer one, and the link is made without the vault's ./. FAILS where that link is then taken for the vault's copy and has a second
	# ./ taken off: it comes back two bytes short
	text = './' + vaults_form(200)
	assert rv.stored_link_text(text) == './' + text
	backed_up_project(job, text)
	refuse(monkeypatch)
	out = tmp_path / 'out'
	out.mkdir()
	code, stdout, err = restore(job, capsys, f'{job.monitor}/{typed}', str(out), '--version', '0')
	link = os.path.join(str(out), 'l' if typed != 'proj' else 'proj/sub/l')
	assert (code, os.readlink(link)) == (0, text), (stdout, err)


@pytest.mark.parametrize('typed', ['proj', 'proj/sub/l'], ids=['in a folder', 'alone'])
def test_a_link_made_again_on_a_target_that_slashes_a_backslash_fails_that_entry(job, tmp_path, capsys, monkeypatch, typed):
	# FAILS where the link made without the ./ is compared with the vault's text, which still has it: the changed link is put in place and counted as restored, with no line
	text = vaults_form(200)[:-2] + '\\y'
	assert rv.stored_link_text(text) == './' + text
	backed_up_project(job, text)
	refuse(monkeypatch)
	target_reads(monkeypatch, job, slashed_by_the_target)
	out = tmp_path / 'out'
	out.mkdir()
	code, stdout, err = restore(job, capsys, f'{job.monitor}/{typed}', str(out), '--version', '0')
	line = f'FAILED proj/sub/l: {rv.LINK_SLASHED_ON_RESTORE}'
	assert code == rv.EXIT_COMMAND_FAILED and line in stdout.splitlines() and line in err.splitlines(), (stdout, err)
	assert not os.path.lexists(os.path.join(str(out), 'l' if typed != 'proj' else 'proj/sub/l'))


@pytest.mark.parametrize('typed', ['proj', 'proj/sub/l'], ids=['in a folder', 'alone'])
def test_a_link_made_again_that_cannot_have_its_owner_is_warned_of(job, tmp_path, capsys, monkeypatch, typed):
	# FAILS where the refused owner goes only to the daemon's log, which a command silences: the link counts as restored with no word
	backed_up_project(job, vaults_form(200))
	refuse(monkeypatch)
	lchown = os.lchown
	def refused_owner(path, *args):
		if os.fsdecode(path).endswith(rv.PARTIAL_COPY_SUFFIX):
			raise OSError(errno.EPERM, os.strerror(errno.EPERM), path)
		return lchown(path, *args)
	monkeypatch.setattr(os, 'lchown', refused_owner)
	out = tmp_path / 'out'
	out.mkdir()
	code, stdout, err = restore(job, capsys, f'{job.monitor}/{typed}', str(out), '--version', '0')
	assert code == 0 and 'WARNING proj/sub/l: copied without all of its metadata: ' in err, (stdout, err)


@pytest.mark.parametrize('what', ['the_second_try_finds_no_room', 'the_second_try_fails', 'put_in_place_finds_no_room', 'a_name_is_taken_meanwhile'])
@pytest.mark.parametrize('typed', ['proj', 'proj/sub/l'], ids=['in a folder', 'alone'])
def test_what_stops_a_link_made_again_is_what_is_told(job, tmp_path, capsys, monkeypatch, typed, what):
	# FAILS where cp's refusal of the longer text still speaks for the link made again: "cannot hold a link that long", with no run again offered and, in a folder, the marker gone
	backed_up_project(job, vaults_form(200))
	refuse(monkeypatch)
	out = tmp_path / 'out'
	out.mkdir()
	told = {'the_second_try_finds_no_room': os.strerror(errno.ENOSPC), 'the_second_try_fails': os.strerror(errno.EIO), 'put_in_place_finds_no_room': os.strerror(errno.ENOSPC),
		'a_name_is_taken_meanwhile': 'appeared while restoring'}[what]
	symlink, place = os.symlink, rv.place_new_entry
	def making(source, path, *args, **kwargs):
		# the second try's own call: cp makes no link here
		if os.fsdecode(path).startswith(str(out)) and os.fsdecode(path).endswith(rv.PARTIAL_COPY_SUFFIX):
			raise OSError(errno.ENOSPC if 'no_room' in what else errno.EIO, os.strerror(errno.ENOSPC if 'no_room' in what else errno.EIO), path)
		return symlink(source, path, *args, **kwargs)
	def placing(temp, dest, *args):
		if os.path.basename(dest) == 'l':
			if what == 'a_name_is_taken_meanwhile':
				raise FileExistsError(errno.EEXIST, os.strerror(errno.EEXIST), dest)
			raise OSError(errno.ENOSPC, os.strerror(errno.ENOSPC), dest)
		return place(temp, dest, *args)
	with monkeypatch.context() as patched:
		if what.startswith('the_second_try'):
			patched.setattr(os, 'symlink', making)
		else:
			patched.setattr(rv, 'place_new_entry', placing)
		code, stdout, err = restore(job, capsys, f'{job.monitor}/{typed}', str(out), '--version', '0')
	link = os.path.join(str(out), 'l' if typed != 'proj' else 'proj/sub/l')
	failed = failed_lines(stdout) + failed_lines(err)
	assert code == rv.EXIT_COMMAND_FAILED and failed and all(told in line and 'cannot hold' not in line for line in failed), (stdout, err)
	assert not os.path.lexists(link) and not [name for name in os.listdir(os.path.dirname(link)) if name.endswith(rv.PARTIAL_COPY_SUFFIX)]
	# a name taken inside the folder restored is one that a run again would put the link over, and is restored alone
	if typed == 'proj' and what != 'a_name_is_taken_meanwhile':
		assert os.path.lexists(os.path.join(str(out), 'proj', rv.RESTORE_MARKER_NAME)) and 'run the same restore again' in stdout, stdout
		code, stdout, err = restore(job, capsys, f'{job.monitor}/proj', str(out), '--version', '0')
		assert (code, os.readlink(link)) == (0, vaults_form(200)), (stdout, err)


# ---- F4: a full comparison whose only difference is a link the vault refuses for its text commits no version. The check probes
# the text with a link of its own in staging, once every other entry dropped out, unless the newest version holds an entry at
# the link's place (leaving the link out then removes that entry, test_the_previous_version_keeps_its_own_link_of_that_name)

def made(link, text):
	'''A symlink of text at link, its folder's mtime kept: the link is the only difference a full comparison finds.'''
	folder = os.stat(os.path.dirname(link))
	os.symlink(text, link)
	os.utime(os.path.dirname(link), ns=(folder.st_atime_ns, folder.st_mtime_ns))


def refuse_the_probe(monkeypatch, job):
	'''The check's probe link in staging refused as too long, as the vault's filesystem refuses the link's text: the probes made.'''
	staging = os.path.realpath(rv.staging_path(job.job_vault))
	real = os.symlink
	probes = []

	def symlink(text, path, *args, **kwargs):
		if os.path.realpath(os.path.dirname(os.fspath(path))) == staging and os.path.basename(os.fspath(path)).startswith('.link-probe-'):
			probes.append(text)
			raise OSError(errno.ENAMETOOLONG, os.strerror(errno.ENAMETOOLONG), path)
		return real(text, path, *args, **kwargs)
	monkeypatch.setattr(os, 'symlink', symlink)
	return probes


def test_a_full_comparison_meeting_only_a_refused_link_makes_no_version(job, monkeypatch, capsys):
	# fails on main: the copy leaves the link out with its line, and the batch commits a version that changes nothing
	seed_monitor(job, {'a': 'a', 'd/b': 'b'})
	versions = run_backup(job)
	run_backup(job)
	link = os.path.join(job.monitor, 'd/l')
	made(link, 't' * 100)
	refuse(monkeypatch)
	probes = refuse_the_probe(monkeypatch, job)
	capsys.readouterr()
	assert run_backup(job) == versions
	assert probes == ['t' * 100] and not tracked(job, 'd/l')
	out = capsys.readouterr()
	assert warned(out.out + out.err, link) == 1


def matched(job):
	'''The vault's matched time: (the version it is recorded for, ns), or None.'''
	manifest = rv.VaultManifest(job.job_vault)
	try:
		return manifest.matched
	finally:
		manifest.close()


def test_a_refused_link_does_not_hold_the_matched_time_of_a_comparison_that_drops_out(job, monkeypatch, capsys):
	# FAILS on cefbb25: the check's line of a link the vault refuses was keyed by the link's plain path in reported, which
	# unreadable_reported() counts for a file the comparison could not read, so a full comparison meeting only the link recorded no matched
	# time: the older one stayed, and every later full comparison read the extended attributes of everything changed since it (links are
	# skipped by that read: the held time bought nothing for the link). The link's line has a key of its own (report_link_refused()), as a
	# name left out has. Here the comparison, which drops out and makes no version, records the time it was given
	seed_monitor(job, {'a': 'a', 'd/b': 'b'})
	versions = run_backup(job)
	run_backup(job)
	link = os.path.join(job.monitor, 'd/l')
	made(link, 't' * 100)
	refuse(monkeypatch)
	refuse_the_probe(monkeypatch, job)
	mark = time.time_ns()
	capsys.readouterr()
	assert run_backup(job, matched_since=time.time_ns()) == versions
	found = matched(job)
	assert found is not None and found[1] >= mark
	out = capsys.readouterr()
	assert warned(out.out + out.err, link) == 1


def test_a_refused_link_does_not_hold_the_matched_time_of_a_version_whose_copy_refused_it(job, monkeypatch, capsys):
	# FAILS on cefbb25: as above for finish_copies(), whose line of a link cp refused added the link's plain path to reported: the first
	# version's walk copied the tree with the link left out, and the batch recorded no matched time. Here it records the one it was given
	seed_monitor(job, {'a': 'a', 'd/b': 'b'})
	link = os.path.join(job.monitor, 'd/l')
	os.symlink('t' * 100, link)
	refuse(monkeypatch)
	mark = time.time_ns()
	capsys.readouterr()
	versions = run_backup(job, matched_since=time.time_ns())
	assert len(versions) == 1 and not os.path.lexists(os.path.join(versions[0], 'd/l'))
	found = matched(job)
	assert found is not None and found[1] >= mark
	out = capsys.readouterr()
	assert warned(out.out + out.err, link) == 1


def test_real_a_full_comparison_meeting_only_a_link_the_vault_refuses_makes_no_version(job, shm, capsys):
	# fails on main: on the vault's XFS the copy is refused, the link left out with its line, and the batch commits a version
	# that changes nothing
	job = job._replace(monitor=os.path.join(shm, 'monitor'))
	seed_monitor(job, {'a': 'a', 'd/b': 'b'})
	link = os.path.join(job.monitor, 'd/l')
	os.symlink('t' * LONG, link)
	versions = run_backup(job)
	capsys.readouterr()
	# the start's full comparison meets it again
	assert run_backup(job) == versions
	out = capsys.readouterr()
	assert warned(out.out + out.err, link) == 1


def test_a_full_comparison_meeting_a_link_in_a_4041_byte_folder_makes_no_version(job, capsys, monkeypatch):
	# fails before the mend of the removal of a copy that was not made (on main too): the removal of the link's partial copy raised ENAMETOOLONG,
	# which fails every batch; and before round 0.55.6's length rule (spec section 5) each comparison committed a version that
	# changed nothing, the link left out by its copy, as the probe sits in staging, at a short path, and passes. Now the check takes
	# the rule first, with no syscall: the copy's temporary name (54 bytes after its slash) passes Linux's 4,095 bytes in a folder
	# whose path in the vault reaches 4,041 bytes, so the link drops out with its line, unprobed, and no version is made
	seed_monitor(job, {'a': 'a'})
	versions = run_backup(job)
	# the version folder's name keeps its length from V0 to V9
	version = versions[-1]
	grow = len(version) - len(job.monitor)
	folder, depth = job.monitor, 0
	while 4041 - (len(folder) + grow) > 250:
		folder = os.path.join(folder, f'{depth:03d}' + 'n' * 196)
		depth += 1
	folder = os.path.join(folder, 'n' * (4041 - len(folder) - grow - 1))
	assert len(folder) + grow == 4041
	os.makedirs(folder)
	# the folders are in the vault before the link comes
	versions = run_backup(job)
	link = os.path.join(folder, 'l')
	made(link, 'short')
	# the probes made, as the check meets the link
	probes = []
	real_symlink = os.symlink
	def symlink(text, path, *args, **kwargs):
		if os.path.basename(os.fspath(path)).startswith('.link-probe-'):
			probes.append(text)
		return real_symlink(text, path, *args, **kwargs)
	monkeypatch.setattr(os, 'symlink', symlink)
	capsys.readouterr()
	for _ in range(2):
		assert run_backup(job) == versions and not os.path.lexists(os.path.join(versions[-1], os.path.relpath(link, job.monitor)))
		out = capsys.readouterr()
		assert warned(out.out + out.err, link) == 1
	assert probes == []
	assert not [name for name in os.listdir(rv.staging_path(job.job_vault)) if name.startswith('.link-probe-')]


def test_a_link_on_a_pool_vault_is_not_probed_and_the_batch_is_not_cleared(job, fake_pool, monkeypatch, capsys):
	# fails at 15b3108: the probe in staging answers for the vault, where a pool of mixed filesystems may copy the link onto
	# another disk, and with it refused (faked here) the batch is cleared: no version. On a pool a link counts as a change, as
	# on 0.55.4: no probe, and the batch commits the version where the copy leaves the link out with its line
	fake_pool.add(job.vault, ['a', 'b'])
	seed_monitor(job, {'a': 'a', 'd/b': 'b'})
	versions = run_backup(job)
	run_backup(job)
	link = os.path.join(job.monitor, 'd/l')
	made(link, 't' * 100)
	refuse(monkeypatch)
	probes = refuse_the_probe(monkeypatch, job)
	capsys.readouterr()
	after = backup(job, ('d/l', 'create'))
	assert probes == [] and len(after) == len(versions) + 1 and not tracked(job, 'd/l')
	out = capsys.readouterr()
	assert warned(out.out + out.err, link) == 1


def test_a_refused_link_under_a_folder_the_version_has_no_row_of_commits_the_folder(job, monkeypatch, capsys):
	# fails on 260f399: a folder's copy walk that could not list p/s (EIO) left p/s/t out of the version, with no row. copy_path() copies it
	# whole for an entry below it, as main does for every batch: the check never asked, dropped a batch of only a link the vault refuses
	# under it, and the folder's readable file stayed out of the newest version
	from tests.harness import commit_with_a_subfolder_unlisted
	seed_monitor(job, {'a': 'a'})
	run_backup(job)
	run_backup(job)
	seed_monitor(job, {'p/s/t/b': 'b'})
	link = os.path.join(job.monitor, 'p/s/t/l')
	os.symlink('t' * 100, link)
	versions = commit_with_a_subfolder_unlisted(job, monkeypatch, 'p/', 'p/s')
	assert os.path.isdir(os.path.join(versions[-1], 'p/s')) and not os.path.lexists(os.path.join(versions[-1], 'p/s/t'))
	refuse(monkeypatch)
	probes = refuse_the_probe(monkeypatch, job)
	capsys.readouterr()
	after = backup(job, ('p/s/t/l', 'create'))
	assert len(after) == len(versions) + 1 and probes == []
	assert read(os.path.join(after[-1], 'p/s/t/b')) == 'b' and not os.path.lexists(os.path.join(after[-1], 'p/s/t/l'))
	out = capsys.readouterr()
	assert warned(out.out + out.err, link) == 1


# ---- round 0.55.9, Q60's fix round (the main session's ruling, 2026-12-08): a symlink whose text holds a byte that is not UTF-8, on a vault whose
# filesystem cannot store one (NTFS keeps a link's text in UTF-16, as it keeps a name: EINVAL on ntfs3 and EILSEQ on ntfs-3g, run in the test VM
# on 2026-12-09), is left out with its own NOT BACKED UP line, as a link the vault cannot hold by its length is (the user's 2026-11-09 pick,
# "Accept: leave it out, warn (Recommended)"), and the job goes on. cp's and the check's probe's refusals are made here, as the tests above make
# the refusals of a link too long

# a link text of 4 bytes, the last not UTF-8 (Latin-1's e acute)
TEXT = os.fsdecode(b'caf\xe9')
STORE_ERRORS = [errno.EINVAL, errno.EILSEQ]


def refuse_text(monkeypatch, code):
	'''
	No copy of a symlink whose text is not UTF-8 is made, as a filesystem that cannot store it says (code), and so is the check's
	probe link in staging ( link_refused_by_vault() ), before anything is made; returns the list of the texts the probe was refused, which
	grows as it is.
	'''
	refuse_copies(monkeypatch, code, rv.UNDECODED_BYTE.search)
	real = os.symlink
	probes = []

	def symlink(text, path, *args, **kwargs):
		if os.path.basename(os.fspath(path)).startswith('.link-probe-') and rv.UNDECODED_BYTE.search(os.fsdecode(text)):
			probes.append(text)
			raise OSError(code, os.strerror(code), path)
		return real(text, path, *args, **kwargs)
	monkeypatch.setattr(os, 'symlink', symlink)
	return probes


def unstored_line(text, path):
	return f'NOT BACKED UP: {path}: {rv.LINK_UNSTORED}; left out of this version' in text


@pytest.mark.parametrize('code', STORE_ERRORS, ids=['EINVAL', 'EILSEQ'])
def test_a_backup_leaves_a_link_whose_text_is_not_utf8_out_and_commits_the_rest(job, monkeypatch, capsys, code):
	# fails on c587acc: the copy's cp line ends with Invalid argument (84, Invalid or incomplete multibyte or wide character, for EILSEQ),
	# which link_too_long() does not take, so finish_copies() fails the attempt: "JobFailure: copying <the link> into the vault failed: cp:
	# cannot create symbolic link ...". The batch commits its other changes, the link is left out of the version with its own line, once, and
	# the next batch that does not meet it says nothing of it
	seed_monitor(job, {'a': 'a', 'd/b': 'b'})
	run_backup(job)
	refuse_text(monkeypatch, code)
	write(job, 'a', 'a2')
	write(job, 'd/c', 'c')
	link = os.path.join(job.monitor, 'd/l')
	os.symlink(TEXT, link)
	capsys.readouterr()
	versions = backup(job, ('a', 'modify'), ('d/c', 'create'), ('d/l', 'create'))
	assert len(versions) == 2
	v1 = versions[-1]
	assert read(os.path.join(v1, 'a')) == 'a2' and read(os.path.join(v1, 'd/c')) == 'c' and read(os.path.join(v1, 'd/b')) == 'b'
	assert not os.path.lexists(os.path.join(v1, 'd/l')) and not tracked(job, 'd/l') and tracked(job, 'd/c')
	out = capsys.readouterr()
	assert warned(out.out + out.err, link) == 1 and unstored_line(out.out + out.err, link)
	write(job, 'a', 'a3')
	versions = backup(job, ('a', 'modify'))
	assert len(versions) == 3
	out = capsys.readouterr()
	assert warned(out.out + out.err, link) == 0


@pytest.mark.parametrize('code', STORE_ERRORS, ids=['EINVAL', 'EILSEQ'])
def test_a_full_comparison_meeting_only_a_link_whose_text_is_not_utf8_makes_no_version(job, monkeypatch, capsys, code):
	# fails on c587acc: the check's probe link in staging answers EINVAL or EILSEQ, which link_refused_by_vault() does not take for a refusal, so
	# the batch is not cleared, its copy fails as above, and the attempt fails (JobFailure). Here the probe is taken for the vault's answer,
	# once, the link is left out with its line, and the comparison, whose only difference it is, makes no version
	seed_monitor(job, {'a': 'a', 'd/b': 'b'})
	versions = run_backup(job)
	run_backup(job)
	link = os.path.join(job.monitor, 'd/l')
	made(link, TEXT)
	probes = refuse_text(monkeypatch, code)
	capsys.readouterr()
	assert run_backup(job) == versions
	assert probes == [TEXT] and not tracked(job, 'd/l')
	out = capsys.readouterr()
	assert warned(out.out + out.err, link) == 1 and unstored_line(out.out + out.err, link)


@pytest.mark.parametrize('code', STORE_ERRORS, ids=['EINVAL', 'EILSEQ'])
def test_a_link_refused_with_einval_or_eilseq_for_a_text_that_is_utf8_still_fails_the_batch(job, monkeypatch, code):
	# pin: the errors count for a text that holds a byte that is not UTF-8 alone. A vault answering one for a link of ASCII text, at the check's
	# probe and at cp's copy, is another failure's: the probe is not taken for a refusal, and the copy fails the attempt, as on 0.55.8
	seed_monitor(job, {'a': 'a'})
	run_backup(job)
	refuse_copies(monkeypatch, code, lambda text: True)
	real = os.symlink
	def symlink(text, path, *args, **kwargs):
		if os.path.basename(os.fspath(path)).startswith('.link-probe-'):
			raise OSError(code, os.strerror(code), path)
		return real(text, path, *args, **kwargs)
	monkeypatch.setattr(os, 'symlink', symlink)
	# nor for a text of a class Windows reserves in a name: the line it would get says the text is not UTF-8
	assert not rv.link_refused_by_vault('t' * 100, job.job_vault) and not rv.link_refused_by_vault('a:b', job.job_vault)
	os.symlink('t' * 100, os.path.join(job.monitor, 'l'))
	with pytest.raises(rv.JobFailure, match=f'into the vault failed: {re.escape(os.strerror(code))}'):
		backup(job, ('l', 'create'))


@pytest.mark.parametrize('code', STORE_ERRORS, ids=['EINVAL', 'EILSEQ'])
def test_a_restore_of_a_link_whose_text_the_target_cannot_store_finishes_without_it_and_asks_for_no_run_again(job, tmp_path, capsys, monkeypatch, code):
	# FAILS on 7f0fcca: finish_restore_copies() counts the failure as one a run again may fix (rerun True), though the target refuses the same
	# text again: the restore holds its target (marker left, "1 failed: run the same restore again"). Here, as for a link too long (check_folder_restore()),
	# the restore finishes with everything else restored, the folders handed over and the marker gone, exits 1, and names the link with cp's own
	# words (the target refusing, as NTFS does for a link text that is not UTF-8: EINVAL on ntfs3, EILSEQ on ntfs-3g)
	backed_up_project(job, TEXT)
	refuse_text(monkeypatch, code)
	out = tmp_path / 'out'
	out.mkdir()
	exit_code, stdout, err = restore(job, capsys, f'{job.monitor}/proj', str(out), '--version', '0')
	assert exit_code == rv.EXIT_COMMAND_FAILED
	failed = failed_lines(stdout)
	assert len(failed) == 1 and failed[0].startswith('FAILED proj/sub/l: cp: cannot create symbolic link') and failed[0].endswith(os.strerror(code))
	assert 'run the same restore again' not in stdout + err
	target = os.path.join(str(out), 'proj')
	assert read(os.path.join(target, 'a')) == 'a' and read(os.path.join(target, 'sub/b')) == 'b'
	assert not os.path.lexists(os.path.join(target, 'sub/l')) and not os.path.lexists(os.path.join(target, rv.RESTORE_MARKER_NAME))
	assert [name for name in os.listdir(os.path.join(target, 'sub')) if name.endswith(rv.PARTIAL_COPY_SUFFIX)] == []


def test_a_restore_of_a_link_the_target_refuses_with_einval_for_a_text_that_is_utf8_is_one_a_run_again_may_fix(job, tmp_path, capsys, monkeypatch):
	# pin (passes on 7f0fcca): EINVAL for a link text that is UTF-8 is another failure's, as for a backup (the pin above): counted as one a run again
	# may fix, the target held with its marker and "run the same restore again" said
	backed_up_project(job, 't' * 100)
	copy_command = rv.copy_command
	monkeypatch.setattr(rv, 'copy_command', lambda source, dest: ['sh', '-c', f'echo "cp: cannot create symbolic link \'$1\': {os.strerror(errno.EINVAL)}" >&2; exit 1', 'sh', dest]
		if os.path.islink(source) else copy_command(source, dest))
	out = tmp_path / 'out'
	out.mkdir()
	exit_code, stdout, err = restore(job, capsys, f'{job.monitor}/proj', str(out), '--version', '0')
	assert exit_code == rv.EXIT_COMMAND_FAILED and len(failed_lines(stdout)) == 1
	assert '1 failed: run the same restore again' in stdout
	assert os.path.lexists(os.path.join(str(out), 'proj', rv.RESTORE_MARKER_NAME))
