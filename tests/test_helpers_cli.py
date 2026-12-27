import errno
import os
import stat
import sys
import threading
import pytest
import reverberator as rv
from tests.test_log_text import alerting_lines

pytestmark = pytest.mark.unit


@pytest.mark.parametrize('value, seconds', [(None, 3.0), ('0.05', 0.05), ('7', 7.0), ('nope', 3.0), ('  ', 3.0), ('0', 3.0), ('-1', 3.0), ('nan', 3.0), ('inf', 3.0)])
def test_the_poll_wait_is_taken_from_the_environment(value, seconds, monkeypatch):
	# 0.56.5, with a parser of its own for this one, took each from 0 on as it is, and time.sleep() raises on -1 and nan, and on inf
	monkeypatch.setattr(rv, 'POLL_WAIT_SECONDS', 5)
	if value is None:
		monkeypatch.delenv('REVERB_POLL_WAIT_SECONDS', raising=False)
	else:
		monkeypatch.setenv('REVERB_POLL_WAIT_SECONDS', value)
	rv.apply_job_timing_from_env()
	assert rv.POLL_WAIT_SECONDS == seconds


from tests.harness import create_job, seed_monitor, write_rule, write_committed_version, write_incomplete_version, committed_versions


def test_harness_write_committed_and_incomplete(tmp_path):
	job = create_job(str(tmp_path))
	seed_monitor(job, {'a.txt': 'hello'})
	v0 = write_committed_version(job, 0, {'a.txt': 'hello'})
	assert os.path.isdir(v0)
	assert os.path.isfile(os.path.join(job.job_vault, 'current_version')) or os.path.islink(os.path.join(job.job_vault, 'current_version'))
	assert committed_versions(job) == [v0]
	orphan = write_incomplete_version(job, 1, {'a.txt': 'x'})
	assert os.path.isdir(orphan)
	assert committed_versions(job) == [v0]


def test_harness_write_rule_explicit_columns(tmp_path):
	job = create_job(str(tmp_path))
	path = write_rule(job)
	assert os.path.isfile(path)
	text = open(path, encoding='utf-8').read()
	assert job.monitor in text
	assert 'N/A' in text
	assert '\tauto\t' not in text


def test_slugify_dirty_and_unicode():
	assert rv.slugify('My Job Name!') == 'my-job-name'
	assert rv.slugify('  spaces--and___underscores  ') == 'spaces-and___underscores'
	assert rv.slugify('über') == 'uber'
	assert rv.slugify('café', allow_unicode=True) == 'café'


def test_get_args_defaults_and_flags():
	args, said = rv.get_args(['rule.tsv'])
	assert args.rule_path == 'rule.tsv' and said.endswith("'rule.tsv'")
	assert args.journal is False
	assert rv.get_args(['--journal', 'rule.tsv'])[0].journal is True
	assert rv.get_args(['-t', '0', 'rule.tsv'])[0].threads == 0
	assert rv.get_args(['-t', '-2', 'rule.tsv'])[0].threads == -2
	assert rv.get_args(['rule.tsv', '-t', '4'])[0].threads == 4
	assert rv.get_args(['--drop_sample_reverb_rule_file', 'out.tsv'])[0].drop_sample_reverb_rule_file is True
	assert rv.get_args(['--verbose', 'rule.tsv'])[0].verbose is True


@pytest.mark.parametrize('argv', [[], ['--verbose']], ids=['bare', 'with_an_option'])
def test_with_no_rule_file_given_the_daemon_takes_the_units_own_or_says_what_it_wants(argv, tmp_path, monkeypatch, capsys):
	# FAILS on 0.56.5: it took a reverb_rule.tsv of the folder it was typed in, and where there was none ended with exit 3 and that name
	standard = tmp_path / 'etc' / 'reverb_rule.tsv'
	monkeypatch.setattr(rv, 'DEFAULT_RULE_PATH', str(standard))
	monkeypatch.chdir(tmp_path)
	(tmp_path / 'reverb_rule.tsv').write_text('one of this folder')
	with pytest.raises(SystemExit) as exc:
		rv.get_args(argv)
	assert exc.value.code == rv.EXIT_USAGE
	err = capsys.readouterr().err
	assert f'give the rule file: RULE_PATH. {standard}, which is taken where none is given, is not there' in err
	# FAILS on 0.56.7 as built: no line a log alert matches, so a unit with no path in it failed with none
	line, = alerting_lines(err)
	assert line.startswith('reverberator EXITING with error: give the rule file')
	standard.parent.mkdir()
	standard.write_text('x')
	args, said = rv.get_args(argv)
	assert args.rule_path == str(standard) and said.endswith(f"'{standard}' (no RULE_PATH was given: taking the standard one)")


def test_the_standard_rule_file_is_the_one_the_shipped_unit_names():
	with open(os.path.join(os.path.dirname(rv.__file__), 'reverberator.service')) as f:
		assert [line.split()[-1] for line in f if line.startswith('ExecStart=')] == [rv.DEFAULT_RULE_PATH]


def test_the_sample_with_no_path_given_is_a_new_file_of_the_folder_as_before():
	assert rv.get_args(['--drop-sample-rule'])[0].rule_path == 'reverb_rule.tsv'


def test_the_help_names_the_standard_rule_file(capsys):
	with pytest.raises(SystemExit) as exc:
		rv.get_args(['--help'])
	out = ' '.join(capsys.readouterr().out.split())
	assert exc.value.code == 0 and f'Without it, {rv.DEFAULT_RULE_PATH} where that is there (--drop-sample-rule: reverb_rule.tsv in the folder it is typed in).' in out and 'SUPPRESS' not in out and 'default: None' not in out


def test_hash_file_full_vs_partial(tmp_path):
	p = tmp_path / 'blob.bin'
	p.write_bytes(b'x' * (rv.HASH_SIZE + 100) + b'TAIL')
	size = p.stat().st_size
	full = rv.hash_file(str(p), size, full_hash=True)
	part = rv.hash_file(str(p), size, full_hash=False)
	assert len(full) == 16
	assert len(part) == 16
	assert full != part


def test_hash_file_refuses_fifo_without_blocking(tmp_path):
	# a file swapped for a FIFO after its lstat would block a plain open forever, with no writer
	fifo = str(tmp_path / 'was_a_file')
	os.mkfifo(fifo)
	outcome = []

	def hash_it():
		try:
			outcome.append(rv.hash_file(fifo, 4096))
		except OSError as e:
			outcome.append(e)
	worker = threading.Thread(target=hash_it, daemon=True)
	worker.start()
	worker.join(timeout=5)
	assert not worker.is_alive(), 'hash_file blocked opening a FIFO'
	assert isinstance(outcome[0], OSError)


@pytest.mark.parametrize('full_hash', [False, True], ids=['tail', 'whole'])
def test_hash_file_does_not_follow_a_link_swapped_in_after_the_lstat(tmp_path, full_hash):
	# fails before the fix wave's FW3 (the final review's s14 (3), s15 (2)): the first open followed a link, so a file its caller's
	# lstat saw, swapped for a link since, was hashed as the file the link leads to, wherever that is (record_vouches() then vouched for
	# a stale copy for a batch). The open takes no link now: ELOOP, an OSError every caller takes as a file not read
	outside = tmp_path / 'outside'
	outside.write_bytes(b'not the monitored file')
	path = str(tmp_path / 'was_a_file')
	os.symlink(str(outside), path)
	with pytest.raises(OSError) as raised:
		rv.hash_file(path, outside.stat().st_size, full_hash=full_hash)
	assert raised.value.errno == errno.ELOOP


def test_check_fs_signature_mismatch(tmp_path):
	assert rv.check_fs_signature(str(tmp_path), 'N/A') is True
	assert rv.check_fs_signature(str(tmp_path), 'this-signature-cannot-match-zzzz') is False


def test_signal_handler_first_clears_green_light_second_exits(monkeypatch):
	rv.GREEN_LIGHT.set()
	exited = []
	monkeypatch.setattr(sys, 'exit', lambda code: exited.append(code))
	monkeypatch.setattr(rv.time, 'sleep', lambda s: None)
	rv.signal_handler(None, None)
	assert rv.GREEN_LIGHT.is_set() is False
	rv.signal_handler(None, None)
	assert exited == [1]



def test_get_args_names_an_argument_it_does_not_know(capsys):
	with pytest.raises(SystemExit) as exc:
		rv.get_args(['--no-such-flag', 'rule.tsv'])
	assert exc.value.code == 2
	assert '--no-such-flag' in capsys.readouterr().err


def test_colliding_job_names_counts_names_used_twice():
	"""Two rows cleaning up to one name are both reported."""
	rules = [rv.ReverbRule('a', *[''] * 11), rv.ReverbRule('b', *[''] * 11), rv.ReverbRule('a', *[''] * 11)]
	assert rv.colliding_job_names(rules) == {'a': 2}


def test_copy_file_meta_keeps_times_to_the_nanosecond(tmp_path):
	source, dest = tmp_path / 'source', tmp_path / 'dest'
	source.write_text('x')
	dest.write_text('x')
	# not a multiple of a microsecond, so a float round trip would move them
	os.utime(source, ns=(1_600_000_000_123_456_789, 1_500_000_000_987_654_321))
	os.chmod(source, 0o640)
	assert rv.copy_file_meta(str(source), str(dest)) is True
	st, copy = os.stat(source), os.stat(dest)
	assert (copy.st_atime_ns, copy.st_mtime_ns) == (1_600_000_000_123_456_789, 1_500_000_000_987_654_321)
	assert (copy.st_mode, copy.st_uid, copy.st_gid) == (st.st_mode, st.st_uid, st.st_gid)
	assert rv.copy_file_meta(str(source), str(tmp_path / 'absent')) is False


def metadata_pair(tmp_path):
	'''(source, dest): a source file with mode 0640, ns times and (where the filesystem keeps them) a user xattr, and a plain dest.'''
	source, dest = tmp_path / 'source', tmp_path / 'dest'
	source.write_text('x')
	dest.write_text('x')
	os.chmod(source, 0o640)
	os.chmod(dest, 0o600)
	os.utime(source, ns=(1_600_000_000_123_456_789, 1_500_000_000_987_654_321))
	try:
		os.setxattr(source, 'user.kept', b'yes')
	except OSError:
		pass
	return str(source), str(dest)


def mode_times_xattrs(path):
	st = os.stat(path)
	try:
		xattrs = {name: os.getxattr(path, name) for name in os.listxattr(path)}
	except OSError:
		xattrs = None
	return stat.S_IMODE(st.st_mode), st.st_atime_ns, st.st_mtime_ns, xattrs


def test_copy_file_meta_still_copies_mode_times_and_xattrs_when_the_chown_fails(tmp_path, monkeypatch, capsys):
	# final fix c: the chown before copystat raised EPERM, and nothing else was copied (0.43 copied the rest first)
	source, dest = metadata_pair(tmp_path)
	def chown(path, uid, gid, *args, **kwargs):
		raise PermissionError(errno.EPERM, os.strerror(errno.EPERM), path)
	monkeypatch.setattr(rv.os, 'chown', chown)
	capsys.readouterr()
	assert rv.copy_file_meta(source, dest) is False
	monkeypatch.undo()
	assert mode_times_xattrs(dest) == mode_times_xattrs(source)
	assert os.strerror(errno.EPERM) in capsys.readouterr().out


def test_copy_file_meta_fails_when_copystat_fails_after_the_chown(tmp_path, monkeypatch, capsys):
	# the owner is set first, then copystat: one that fails is reported, and since round 0.56 (spec section 17, step 4) the mode and the
	# times are set all the same, to the nanosecond, so the copy differs from the source only by what copystat() did not copy (here, as
	# the stand-in fails before any of its steps, the extended attributes)
	source, dest = metadata_pair(tmp_path)
	owners = []
	real_chown = os.chown
	def chown(path, uid, gid, *args, **kwargs):
		owners.append((os.fspath(path), uid, gid))
		return real_chown(path, uid, gid, *args, **kwargs)
	def copystat(*args, **kwargs):
		raise OSError(errno.EIO, os.strerror(errno.EIO))
	monkeypatch.setattr(rv.os, 'chown', chown)
	monkeypatch.setattr(rv, 'copystat', copystat)
	capsys.readouterr()
	assert rv.copy_file_meta(source, dest) is False
	monkeypatch.undo()
	assert owners == [(dest, os.stat(source).st_uid, os.stat(source).st_gid)]
	assert mode_times_xattrs(dest)[:3] == mode_times_xattrs(source)[:3] == (0o640, 1_600_000_000_123_456_789, 1_500_000_000_987_654_321)
	assert not mode_times_xattrs(dest)[3]
	assert 'Failed to copy metadata' in capsys.readouterr().out
