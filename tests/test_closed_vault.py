'''
Who can get into a job's vault, and read its database: the modes they are made with, the WARNING of a start on a vault that other users can get into, and what a
command says to a user the vault is closed to. A second user needs root, so the unit tests stand in for one: a folder of mode 000 for a vault
that is closed, os.geteuid() for the daemon's user; the last test has a real one.
'''
import contextlib
import errno
import os
import shutil
import stat
import subprocess
import sys
import tempfile
import threading

import pytest

import reverberator as rv
from tests.harness import running_job, change_list_of, create_job, reverberator_script, run_backup, seed_monitor, wait_for_committed_count, write_rule

as_another_user = pytest.mark.skipif(os.geteuid() == 0, reason='root reads a folder of mode 000: this runs unprivileged (the container)')
CLOSED = '; it is closed to this user and open to root: run this command as the user the daemon runs as, usually root'


def mode_of(path):
	return stat.S_IMODE(os.stat(path).st_mode)


@pytest.fixture
def open_job(monkeypatch):
	'''A job in a folder of /tmp that every user can get into, as each folder above it (pytest's own are closed), made under the umask 022.'''
	old = os.umask(0o022)
	root = tempfile.mkdtemp(prefix='reverb-open-', dir='/tmp')
	os.chmod(root, 0o755)
	try:
		job = create_job(root)
		seed_monitor(job, {'a.txt': 'a'})
		yield job
	finally:
		os.umask(old)
		shutil.rmtree(root)


def start(job, monkeypatch, fails=0):
	'''
	One start of job as the daemon runs it, run_job() with the real backuper() alone, until its first version is committed: its first fails attempts
	fail in their backup, once the vault was there. Returns how many attempts it took.
	'''
	real, attempts = rv.do_backup, []
	def do_backup(*args, **kwargs):
		if len(attempts) <= fails:
			raise OSError(5, 'Input/output error')
		return real(*args, **kwargs)
	monkeypatch.setattr(rv, 'do_backup', do_backup)
	monkeypatch.setattr(rv, 'job_retry_delay', lambda failures: 0)
	ready = threading.Event()
	ready.set()
	def start_attempt(control, attempt):
		attempts.append(attempt)
		thread = threading.Thread(target=rv.backuper, args=(job.job_name, rv.ChangeEventQueue(job.monitor), threading.Lock(), job.monitor, job.vault, 'N/A',
			threading.Event(), ready), kwargs=dict(job=control), name=f'{job.job_name} backuper', daemon=True)
		thread.start()
		return [thread]
	runner = threading.Thread(target=rv.run_job, args=(rv.JobControl(job.job_name), start_attempt), daemon=True)
	runner.start()
	try:
		wait_for_committed_count(job, 1)
	finally:
		rv.GREEN_LIGHT.clear()
		runner.join(10)
		rv.GREEN_LIGHT.set()
		monkeypatch.setattr(rv, 'do_backup', real)
	assert not runner.is_alive(), 'the job did not stop'
	return len(attempts)


# --- the mode of a new job's vault ---

@pytest.mark.unit
@pytest.mark.parametrize('made_by', ['the_wait', 'a_backup', 'a_start'])
def test_a_new_job_vault_is_made_for_its_owner_alone(open_job, monkeypatch, poll_fast, made_by):
	# FAILS: 0755, as the umask leaves it. The Vault Path above it, made by the start where it is not there, and the version's folder in it keep
	# the umask's mode
	if made_by == 'the_wait':
		assert rv.wait_for_path(running_job(), None, open_job.job_vault, 'job vault not made yet', create=True, vault=True)
	elif made_by == 'a_backup':
		run_backup(open_job)
	else:
		os.rmdir(open_job.vault)
		start(open_job, monkeypatch)
	assert mode_of(open_job.job_vault) == 0o700 and mode_of(open_job.vault) == 0o755
	if made_by != 'the_wait':
		version = os.path.join(open_job.job_vault, os.readlink(os.path.join(open_job.job_vault, 'current_version')))
		assert mode_of(version) == 0o755


@pytest.mark.unit
@pytest.mark.parametrize('mode', [0o755, 0o750, 0o2770])
def test_a_job_vault_that_is_there_keeps_its_mode(open_job, monkeypatch, poll_fast, mode):
	# pin: a start and its backup change no mode of a folder that is there, the job vault's or the Vault Path's
	os.mkdir(open_job.job_vault)
	os.chmod(open_job.job_vault, mode)
	os.chmod(open_job.vault, 0o751)
	start(open_job, monkeypatch)
	assert mode_of(open_job.job_vault) == mode and mode_of(open_job.vault) == 0o751


# --- the vault's database, in a vault that is open ---

def database_files(job):
	return [os.path.join(job.job_vault, rv.MANIFEST_FILE_NAME + suffix) for suffix in ('', '-journal')]


def chmods_file(path):
	'''The file a chmod of path is for: the daemon asks by its handle's name in /proc.'''
	return os.readlink(path) if str(path).startswith('/proc/self/fd/') else path


@pytest.mark.unit
@pytest.mark.parametrize('left', ['none', 'an_older_releases', 'no_database'])
def test_the_vaults_database_can_be_read_by_its_owner_alone(open_job, monkeypatch, capsys, left):
	# FAILS on 0.56.6. One made anew is closed while it is empty, one that an older release left at the next backup, once and without a word, one
	# that is no database as it is started over; the change lists keep the umask's mode
	os.mkdir(open_job.job_vault, 0o755)
	files, closed = database_files(open_job), []
	if left != 'none':
		run_backup(open_job)
		for path in files:
			os.chmod(path, 0o644)
	if left == 'no_database':
		with open(files[0], 'w') as f:
			f.write('no database ' * 1000)
	real = os.chmod
	def chmod(path, mode, **kwargs):
		if chmods_file(path) in files:
			closed.append(os.path.getsize(path))
		real(path, mode, **kwargs)
	monkeypatch.setattr(os, 'chmod', chmod)
	capsys.readouterr()
	for name in ('b.txt', 'c.txt'):
		seed_monitor(open_job, {name: name})
		version = run_backup(open_job)[-1]
		assert [mode_of(path) for path in files] == [0o600, 0o600] and len(closed) == 2
		assert mode_of(change_list_of(version)) == 0o644
	assert left == 'an_older_releases' or closed == [0, 0]
	assert left == 'no_database' or rv.MANIFEST_FILE_NAME not in capsys.readouterr().out


@pytest.mark.unit
@pytest.mark.parametrize('answer', ['refuses', 'passes_over'])
def test_a_backup_goes_on_where_the_vault_keeps_no_modes(open_job, monkeypatch, capsys, answer):
	# FAT refuses the request, a share can pass over it: either way the backup is made and nothing is said
	os.mkdir(open_job.job_vault, 0o755)
	files, asked, real = database_files(open_job), [], os.chmod
	def chmod(path, mode, **kwargs):
		if chmods_file(path) not in files:
			return real(path, mode, **kwargs)
		asked.append(chmods_file(path))
		if answer == 'refuses':
			raise PermissionError(errno.EPERM, os.strerror(errno.EPERM), path)
	monkeypatch.setattr(os, 'chmod', chmod)
	capsys.readouterr()
	for name in ('b.txt', 'c.txt'):
		seed_monitor(open_job, {name: name})
		run_backup(open_job)
	assert asked == files * 2
	assert rv.MANIFEST_FILE_NAME not in capsys.readouterr().out


@pytest.mark.unit
def test_the_mode_of_the_database_is_set_on_every_glibc(open_job, monkeypatch):
	# FAILS: here a glibc that refuses every file a mode set without following (NotImplementedError), as an older one does
	os.mkdir(open_job.job_vault, 0o755)
	run_backup(open_job)
	files = database_files(open_job)
	for path in files:
		os.chmod(path, 0o644)
	real = os.chmod
	def chmod(path, mode, *args, follow_symlinks=True, **kwargs):
		if not follow_symlinks:
			raise NotImplementedError('chmod: follow_symlinks unavailable on this platform')
		real(path, mode, *args, **kwargs)
	monkeypatch.setattr(os, 'chmod', chmod)
	seed_monitor(open_job, {'b.txt': 'b'})
	run_backup(open_job)
	assert [mode_of(path) for path in files] == [0o600, 0o600]


@pytest.mark.unit
def test_the_mode_is_set_with_no_lock_of_this_process_let_go(open_job):
	# pin: a close of an ordinary handle on SQLite's file would let go of the locks this process holds on it (POSIX), so the mode is set by an O_PATH one
	seed_monitor(open_job, {'a.txt': 'a'})
	run_backup(open_job)
	database, _ = database_files(open_job)
	first = rv.VaultManifest(open_job.job_vault)
	first.begin()
	os.chmod(database, 0o644)
	second = rv.VaultManifest(open_job.job_vault)
	asks = 'import sqlite3, sys\nc = sqlite3.connect(sys.argv[1], isolation_level=None, timeout=0)\ntry:\n c.execute("BEGIN IMMEDIATE")\n print("free")\nexcept sqlite3.OperationalError as e:\n print(e)'
	said = subprocess.run([sys.executable, '-c', asks, database], capture_output=True, text=True).stdout.strip()
	second.close()
	first.close()
	assert said == 'database is locked' and mode_of(database) == 0o600


@pytest.mark.unit
def test_a_link_in_the_databases_place_changes_no_mode_elsewhere(open_job):
	# pin, 0.56.6 passes: SQLite follows such a link, and the mode of what it leads to is not the daemon's to set
	elsewhere = os.path.join(open_job.root, 'elsewhere')
	open(elsewhere, 'w').close()
	os.mkdir(open_job.job_vault, 0o755)
	os.symlink(elsewhere, database_files(open_job)[0])
	run_backup(open_job)
	assert mode_of(elsewhere) == 0o644 and os.path.getsize(elsewhere) > 0


@pytest.mark.unit
def test_a_link_put_at_the_journals_name_after_its_look_changes_no_mode_elsewhere(open_job, monkeypatch):
	# FAILS: the mode was set through a link that took the journal's place between the look and the change
	os.mkdir(open_job.job_vault, 0o755)
	run_backup(open_job)
	journal = database_files(open_job)[1]
	os.chmod(journal, 0o644)
	elsewhere = os.path.join(open_job.root, 'elsewhere')
	open(elsewhere, 'w').close()
	os.chmod(elsewhere, 0o644)
	real, swapped = os.fstat, []
	def fstat(fd):
		st = real(fd)
		if not swapped and sys._getframe(1).f_code.co_name == '_open' and os.readlink(f'/proc/self/fd/{fd}') == journal:
			swapped.append(fd)
			os.unlink(journal)
			os.symlink(elsewhere, journal)
		return st
	monkeypatch.setattr(os, 'fstat', fstat)
	seed_monitor(open_job, {'b.txt': 'b'})
	with contextlib.suppress(Exception):
		run_backup(open_job)
	assert swapped and mode_of(elsewhere) == 0o644


# --- the WARNING of a start ---

def warnings_of_an_open_vault(job, capsys):
	out = capsys.readouterr()
	return [line for line in (out.out + out.err).splitlines() if 'can be entered by other users' in line]


def folders_of_others(monkeypatch, *theirs):
	'''
	The owners as command_to_close() reads them, for folders the test made, which are all the runner's own: each folder reads as root's, those in theirs as
	another user's (a real second owner needs root: the last test has one).
	'''
	real, real_stat = rv.command_to_close, os.stat
	def owned(path, *args, **kwargs):
		kind, (fields, rest) = real_stat(path, *args, **kwargs).__reduce__()
		return kind((*fields[:4], 1234 if path in theirs else 0, *fields[5:]), rest)
	def asked(job_vault):
		with monkeypatch.context() as patch:
			patch.setattr(os, 'stat', owned)
			return real(job_vault)
	monkeypatch.setattr(rv, 'command_to_close', asked)


def owners_on_the_way(monkeypatch, theirs=None):
	'''The owners as unsafe_folder_on_path() reads them, stood in as folders_of_others() does: root's, and theirs, when given, another user's.'''
	real, real_lstat = rv.unsafe_folder_on_path, os.lstat
	def owned(path, *args, **kwargs):
		kind, (fields, rest) = real_lstat(path, *args, **kwargs).__reduce__()
		return kind((*fields[:4], 5678 if path == theirs else 0, *fields[5:]), rest)
	def asked(*args):
		with monkeypatch.context() as patch:
			patch.setattr(os, 'lstat', owned)
			return real(*args)
	monkeypatch.setattr(rv, 'unsafe_folder_on_path', asked)


CHMOD, CHOWN = 'chmod 700 {0}', 'chown root {0}; chmod 700 {0}'


@pytest.mark.unit
@pytest.mark.parametrize('own, above, uid, theirs, told', [
	pytest.param(0o755, 0o755, 0, '', CHMOD, id='open_to_all'),
	pytest.param(0o750, 0o755, 0, '', CHMOD, id='open_to_its_group'),
	pytest.param(0o711, 0o755, 0, '', CHMOD, id='entered_and_not_listed'),
	pytest.param(0o744, 0o755, 0, '', None, id='listed_and_not_entered'),
	pytest.param(0o700, 0o755, 0, '', None, id='closed'),
	pytest.param(None, 0o755, 0, '', None, id='made_by_the_start'),
	pytest.param(0o755, 0o700, 0, '', None, id='a_closed_folder_above'),
	pytest.param(0o700, 0o755, 0, 'vault', CHOWN, id='another_users_vault'),
	pytest.param(0o755, 0o700, 0, 'above', CHMOD, id='another_users_closed_folder_above'),
	pytest.param(0o700, 0o700, 0, 'vault', None, id='another_users_vault_below_a_closed_folder'),
	pytest.param(0o755, 0o755, 1234, '', None, id='a_daemon_that_is_not_roots'),
])
def test_a_start_names_a_vault_other_users_can_get_into_once(open_job, monkeypatch, poll_fast, capsys, own, above, uid, theirs, told):
	# FAILS on 0.56.3, which has no command_to_close(). Where `told`, one WARNING a start, over its three attempts here, that names the command; else none. An owner can open its own folder
	if own is not None:
		os.mkdir(open_job.job_vault)
		os.chmod(open_job.job_vault, own)
	os.chmod(open_job.vault, above)
	monkeypatch.setattr(os, 'geteuid', lambda: uid)
	folders_of_others(monkeypatch, *{'': (), 'vault': (open_job.job_vault,), 'above': (open_job.vault,)}[theirs])
	assert start(open_job, monkeypatch, fails=2) == 3
	vault = open_job.job_vault
	lines = warnings_of_an_open_vault(open_job, capsys)
	assert len(lines) == (told is not None)
	if told:
		assert '[WARNING]' in lines[0]
		assert lines[0].endswith(f'| {open_job.job_name} | {vault} can be entered by other users of this machine: close it with {told.format(vault)}, '
			'unless you trust each of them with it')


@pytest.mark.unit
def test_a_vault_through_a_link_is_judged_by_the_folders_it_leads_through(open_job):
	# FAILS: rv.command_to_close() is new. The folders above are the real path's: one closed there keeps others out, whatever the link's own folder is.
	# The command names the vault as it is spelled, quoted for a shell
	os.makedirs(os.path.join(open_job.root, 'disk', 'vaults', 'my job'))
	link = os.path.join(open_job.root, 'link')
	os.symlink('disk/vaults', link)
	assert rv.command_to_close(os.path.join(link, 'my job')) == f"chmod 700 '{link}/my job'"
	os.chmod(os.path.join(open_job.root, 'disk'), 0o700)
	assert not rv.command_to_close(os.path.join(link, 'my job'))


# --- the WARNING of a start on a vault on whose way another user can change a folder or turn a link ---

def warnings_of_the_way(job, capsys):
	out = capsys.readouterr()
	return [line for line in (out.out + out.err).splitlines() if f'on the way to {job.job_vault}' in line]


@pytest.mark.unit
@pytest.mark.parametrize('own, above, uid, theirs, told', [
	pytest.param(0o700, 0o755, 0, True, True, id='another_users_folder_above'),
	pytest.param(0o700, 0o775, 0, False, True, id='a_folder_above_its_group_may_write_in'),
	pytest.param(0o700, 0o1777, 0, False, False, id='a_sticky_folder_above'),
	pytest.param(0o700, 0o755, 0, False, False, id='roots_folders'),
	pytest.param(0o755, 0o755, 0, True, True, id='an_open_vault_too_which_has_its_own_line_besides'),
	pytest.param(0o700, 0o755, 1234, True, False, id='a_daemon_that_is_not_roots'),
])
def test_a_start_names_the_folder_above_a_vault_that_another_user_can_change_once(open_job, monkeypatch, poll_fast, capsys, own, above, uid, theirs, told):
	# FAILS on 0.56.4, which says nothing of the way to a vault (and on 8e90573 for an open one). One WARNING a start, over its three attempts here
	os.mkdir(open_job.job_vault)
	os.chmod(open_job.job_vault, own)
	os.chmod(open_job.vault, above)
	monkeypatch.setattr(os, 'geteuid', lambda: uid)
	folders_of_others(monkeypatch)
	owners_on_the_way(monkeypatch, open_job.vault if theirs else None)
	assert start(open_job, monkeypatch, fails=2) == 3
	lines = warnings_of_the_way(open_job, capsys)
	assert len(lines) == told
	if told:
		assert '[WARNING]' in lines[0] and lines[0].endswith(f'| {open_job.job_name} | another user can change {open_job.vault}, on the way to {open_job.job_vault}: '
			'move the vault below folders that only root can change, or let root alone change this one, unless you trust them with it')


@pytest.mark.unit
@pytest.mark.parametrize('where', ['the Vault Path', 'a folder above the Vault Path', "the job's own folder"])
def test_a_start_names_a_link_on_the_way_to_the_vault_that_another_user_can_turn(open_job, monkeypatch, poll_fast, capsys, where):
	# FAILS on 8e90573: silent, as it asked the folders above the vault's real path alone. The link stands in another user's folder, the vault in root's
	theirs, real = os.path.join(open_job.root, 'theirs'), os.path.join(open_job.root, 'real')
	os.mkdir(theirs)
	if where == "the job's own folder":
		link, vault, leads_to = os.path.join(theirs, open_job.job_name), theirs, os.path.join(real, open_job.job_name)
	else:
		link, leads_to = os.path.join(theirs, 'way'), real
		vault = link if where == 'the Vault Path' else os.path.join(link, 'vault')
	job = open_job._replace(vault=vault, job_vault=os.path.join(vault, open_job.job_name))
	os.makedirs(leads_to)
	os.symlink(leads_to, link)
	os.makedirs(job.job_vault, exist_ok=True)
	os.chmod(job.job_vault, 0o700)
	monkeypatch.setattr(os, 'geteuid', lambda: 0)
	folders_of_others(monkeypatch)
	# the owners as the way is judged: root's, but for the folder that holds the link
	real_lstat = os.lstat
	def owned(path, *args, **kwargs):
		kind, (fields, rest) = real_lstat(path, *args, **kwargs).__reduce__()
		return kind((*fields[:4], 5678 if path == theirs else 0, *fields[5:]), rest)
	for name in ('unsafe_folder_on_path', 'resolve_through_own_links'):
		def asked(*args, judge=getattr(rv, name)):
			with monkeypatch.context() as patch:
				patch.setattr(os, 'lstat', owned)
				return judge(*args)
		monkeypatch.setattr(rv, name, asked)
	start(job, monkeypatch)
	lines = warnings_of_the_way(job, capsys)
	assert len(lines) == 1 and lines[0].endswith(f"| {job.job_name} | the link {link} is another user's, or lies in a folder another user can change, on the way to {job.job_vault}: "
		'move the vault below folders that only root can change, or let root alone change this one, unless you trust them with it'), lines


@pytest.mark.unit
def test_a_vault_on_a_pool_is_judged_on_each_disk(job, fake_pool):
	# FAILS on 0.56.4, which asks the pool alone, whose folder is the first disk's. A pool whose disks cannot be listed names none, as the scan after it says that
	pool = fake_pool.add(job.vault, ['a', 'b'])
	places = [os.path.join(disk, 'job') for disk in pool]
	for place in places:
		os.makedirs(place, exist_ok=True)
		os.chmod(place, 0o700)
	assert rv.changeable_way(job.job_vault) is None
	os.chmod(places[1], 0o770)
	assert rv.changeable_way(job.job_vault) == f'another user can change {places[1]}'
	fake_pool.unreadable(os.path.realpath(job.vault))
	assert rv.changeable_way(job.job_vault) is None


@pytest.mark.unit
def test_a_start_says_one_line_of_an_open_vault_on_a_pool_that_its_group_may_write_in(open_job, fake_pool, monkeypatch, poll_fast, capsys):
	# FAILS on 169b915: a second line said to move the vault below other folders, of its own folder on a disk, where the first line's chmod 700 ends both
	places = [os.path.join(disk, open_job.job_name) for disk in fake_pool.add(open_job.vault, [os.path.join(open_job.root, name) for name in ('a', 'b')])]
	for folder in (open_job.job_vault, *places):
		os.mkdir(folder)
		os.chmod(folder, 0o775)
	monkeypatch.setattr(os, 'geteuid', lambda: 0)
	folders_of_others(monkeypatch)
	owners_on_the_way(monkeypatch)
	start(open_job, monkeypatch)
	out = capsys.readouterr()
	lines = [line for line in (out.out + out.err).splitlines() if 'can be entered by other users' in line or 'on the way to' in line]
	assert len(lines) == 1 and 'close it with chmod 700' in lines[0], lines


@pytest.mark.unit
def test_a_link_on_a_pool_that_lists_no_disks_is_no_reason_for_a_line(job, fake_pool):
	# FAILS on 169b915: each start warned of such a link, as on a bind mount of a pool's folder, and named nobody. The folders on the way are judged all the same
	fake_pool.add(job.vault, ['a', 'b'])
	other = os.path.join(job.root, 'other')
	os.makedirs(os.path.join(other, job.job_name))
	os.symlink('../other', os.path.join(job.vault, 'way'))
	fake_pool.unreadable(os.path.realpath(job.vault))
	through = os.path.join(job.vault, 'way', job.job_name)
	assert rv.changeable_way(through) is None
	os.chmod(other, 0o770)
	assert rv.changeable_way(through) == f'another user can change {other}'


# --- what a command says of a vault closed to its user ---

def command_line(job, command, *more):
	path = os.path.join(job.monitor, 'a.txt')
	return {'status': ['status'], 'history': ['history', path], 'restore': ['restore', path, job.root, '--version', '0']}[command] + ['--rule', job.rule_path, *more]


@pytest.mark.unit
def test_a_vault_is_asked_after_by_the_effective_ids(open_job, monkeypatch):
	# pin, 0.56.3 passes: by the real ids, which pass over an effective uid and, for a user who is not root, a capability, a process that may read the vault would be stopped
	os.mkdir(open_job.job_vault)
	real = os.access
	monkeypatch.setattr(os, 'access', lambda path, mode, effective_ids=False, **kwargs: effective_ids and real(path, mode, **kwargs))
	rv.require_job_vault(open_job.job_vault)


@pytest.mark.unit
def test_an_error_that_is_not_a_closed_door_names_nobody(open_job, capsys, monkeypatch):
	# pin: a dead disk's or a stale mount's line must not send its reader to root
	write_rule(open_job)
	def dead(job_vault):
		raise OSError(errno.EIO, os.strerror(errno.EIO), job_vault)
	monkeypatch.setattr(rv, 'list_versions', dead)
	monkeypatch.setattr(os, 'geteuid', lambda: 1234)
	capsys.readouterr()
	assert rv.run_command(['status', '--rule', open_job.rule_path, '--state_dir', os.path.join(open_job.root, 'state')]) == 0
	assert f"vault not readable: {open_job.vault}: [Errno 5] Input/output error: '{open_job.job_vault}'\n" in capsys.readouterr().out


@as_another_user
@pytest.mark.unit
def test_a_command_stops_at_a_vault_it_may_list_and_not_enter(open_job, capsys):
	# FAILS on 0.56.3, whose line is of its staging folder. Listing it is not enough, and the line is the vault's
	run_backup(open_job)
	write_rule(open_job)
	os.chmod(open_job.job_vault, 0o600)
	try:
		capsys.readouterr()
		code = rv.run_command(command_line(open_job, 'history', '--state_dir', os.path.join(open_job.root, 'state')))
		assert (code, capsys.readouterr().err) == (rv.EXIT_COMMAND_FAILED,
			f"The vault {open_job.job_vault} cannot be read: [Errno 13] Permission denied: '{open_job.job_vault}'{CLOSED}\n")
	finally:
		os.chmod(open_job.job_vault, 0o755)


@as_another_user
@pytest.mark.unit
@pytest.mark.parametrize('command', ['status', 'history', 'restore'])
@pytest.mark.parametrize('closed', ['job_vault', 'vault_path'])
def test_a_command_says_who_can_read_a_vault_closed_to_its_user(open_job, capsys, monkeypatch, command, closed):
	# FAILS: the error alone, for the job vault's in history and restore a line on its staging folder and the vault's layout. As root (an NFS export
	# that squashes root, say) there is nobody to name
	run_backup(open_job)
	write_rule(open_job)
	state = os.path.join(open_job.root, 'state')
	folder = open_job.job_vault if closed == 'job_vault' else open_job.vault
	why = f"[Errno 13] Permission denied: '{open_job.job_vault}'"
	os.chmod(folder, 0)
	try:
		for hint, uid in ((CLOSED, os.geteuid()), ('', 0)):
			monkeypatch.setattr(os, 'geteuid', lambda: uid)
			capsys.readouterr()
			code = rv.run_command(command_line(open_job, command, '--state_dir', state))
			said = capsys.readouterr()
			if command == 'status':
				assert code == 0 and f'vault not readable: {open_job.vault}: {why}{hint}\n' in said.out, said
			else:
				assert (code, said.out, said.err) == (rv.EXIT_COMMAND_FAILED, '', f'The vault {open_job.job_vault} cannot be read: {why}{hint}\n')
	finally:
		os.chmod(folder, 0o755)


@as_another_user
@pytest.mark.unit
@pytest.mark.parametrize('command', ['history', 'restore'])
def test_a_command_says_who_can_take_a_lock_closed_to_its_user(open_job, capsys, command):
	# FAILS: the error alone. The daemon's lock files are its own (0600), so this is what another user meets first with the daemon's state folder
	run_backup(open_job)
	write_rule(open_job)
	state = os.path.join(open_job.root, 'state')
	os.mkdir(state)
	lock = rv.job_lock_path(open_job.job_name, 'history', state)
	os.close(rv.open_job_lock(lock))
	os.chmod(lock, 0)
	capsys.readouterr()
	code = rv.run_command(command_line(open_job, command, '--state_dir', state))
	assert (code, capsys.readouterr().err) == (rv.EXIT_COMMAND_FAILED, f'Cannot take the history lock of job {open_job.job_name}, which keeps its versions '
		f"from being pruned while they are read: [Errno 13] Permission denied: '{lock}'{CLOSED}\n")


@as_another_user
@pytest.mark.unit
@pytest.mark.parametrize('rule', ['--rule', 'no --rule'])
@pytest.mark.parametrize('command', ['status', 'status --json', 'history', 'restore'])
def test_a_command_says_who_can_read_the_daemons_records_closed_to_its_user(open_job, capsys, command, rule):
	# FAILS on 0.56.6, which took such a record for none
	run_backup(open_job)
	write_rule(open_job)
	state = os.path.join(open_job.root, 'state')
	rv.StatusBoard(state, open_job.rule_path)
	record = os.path.join(state, 'daemon.json')
	os.chmod(record, 0)
	command, *form = command.split()
	argv = command_line(open_job, command, '--state_dir', state, *form)
	if rule != '--rule':
		at = argv.index('--rule')
		argv = argv[:at] + argv[at + 2:]
	capsys.readouterr()
	code = rv.run_command(argv)
	assert (code, *capsys.readouterr()) == (rv.EXIT_COMMAND_FAILED, '', f"The daemon's status records cannot be read: [Errno 13] Permission denied: '{record}'{CLOSED}\n")


@pytest.mark.process
@pytest.mark.skipif(os.geteuid() != 0, reason='needs root, for a second user')
def test_a_second_user_is_kept_out_of_a_new_vault_and_told_to_run_the_commands_as_root(open_job):
	# FAILS: the vault is open. The vault, its rule and its state folder as root's daemon leaves them, and each command run by uid 65534, with
	# the daemon's state folder and with one of its own; then the vault opened by root's chmod, as before
	def as_user(*command):
		return subprocess.run(command, user=65534, group=65534, extra_groups=[], capture_output=True, text=True, cwd='/')
	run_backup(open_job)
	write_rule(open_job)
	state, own_state = os.path.join(open_job.root, 'state'), os.path.join(open_job.root, 'own')
	os.mkdir(state)
	os.close(rv.open_job_lock(rv.job_lock_path(open_job.job_name, 'history', state)))
	os.mkdir(own_state)
	os.chown(own_state, 65534, 65534)
	run = lambda command, state_dir: as_user(sys.executable, reverberator_script(), *command_line(open_job, command, '--state_dir', state_dir))
	if as_user(sys.executable, reverberator_script(), 'status', '--help').returncode:
		pytest.skip(f'uid 65534 cannot run {sys.executable} on {reverberator_script()}')
	assert as_user('ls', open_job.job_vault).returncode != 0
	for state_dir in (state, own_state):
		shown = run('status', state_dir)
		assert shown.returncode == 0 and f'vault not readable: {open_job.vault}: ' in shown.stdout and CLOSED in shown.stdout, shown
		for command in ('history', 'restore'):
			refused = run(command, state_dir)
			assert refused.returncode == rv.EXIT_COMMAND_FAILED and refused.stderr.endswith(CLOSED + '\n'), refused
			assert ('history lock' in refused.stderr) == (state_dir == state), refused
	os.chmod(open_job.job_vault, 0o755)
	assert as_user('ls', open_job.job_vault).returncode == 0
	assert 'last backup' in run('status', state).stdout and run('history', own_state).returncode == 0
	# in the open vault the database is closed still, as the daemon's records are, whatever the vault's mode
	assert as_user('cat', os.path.join(open_job.job_vault, rv.MANIFEST_FILE_NAME)).returncode != 0
	rv.StatusBoard(state, open_job.rule_path)
	refused = run('status', state)
	assert (refused.returncode, refused.stdout, refused.stderr.count('\n')) == (rv.EXIT_COMMAND_FAILED, '', 1) and refused.stderr.endswith(CLOSED + '\n'), refused
	# the vault given to that user, who gets in again: the command a WARNING names shuts that user out
	os.chown(open_job.job_vault, 65534, 65534)
	os.chmod(open_job.job_vault, 0o700)
	assert as_user('ls', open_job.job_vault).returncode == 0
	subprocess.run(rv.command_to_close(open_job.job_vault), shell=True, check=True)
	assert as_user('ls', open_job.job_vault).returncode != 0 and rv.command_to_close(open_job.job_vault) == ''
