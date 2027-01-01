import os
import types

import pytest
import reverberator as rv
from tests.harness import write_rule

pytestmark = pytest.mark.unit

HEADER = 'UUID LABEL PARTUUID PARTLABEL WWN SERIAL MODEL NAME KNAME PKNAME'
ROOT = '22 1 8:1 / / rw - ext4 /dev/sda1 rw\n'


class Disk:
	'''What the stand-ins say: source is what the mount table names as the one mount's, line is lsblk's line of it (None: it fails), asked the commands run.'''
	def __init__(self, table):
		self.table, self.line, self.asked = table, '4b1c-aa backup sdb1 sdb1 sdb', []
		self.source = '/dev/sdb1'

	@property
	def source(self):
		return self._source

	@source.setter
	def source(self, source):
		self._source = source
		self.table.write_text(ROOT.replace('/dev/sda1', source))

	def mounted_at(self, path, fstype, source, options='rw,user_id=0,group_id=0,allow_other'):
		self.table.write_text(ROOT + f'40 22 0:40 / {os.path.realpath(path)} rw - {fstype} {source} {options}\n')

	def run_command(self, command, **kwargs):
		# a signature takes no command but this one: df, which other releases asked, also asks the filesystem how full it is, and not every one answers that
		assert command[0] == 'lsblk'
		self.asked.append(command)
		return types.SimpleNamespace(returncode=32 if self.line is None else 0, stdout=[] if self.line is None else [HEADER, self.line])


@pytest.fixture
def disk(tmp_path, monkeypatch):
	'''A stand-in mount table with one mount, that of /, and one for lsblk (Disk).'''
	found = Disk(tmp_path / 'mountinfo')
	monkeypatch.setattr(rv, 'MOUNTINFO_PATH', str(found.table))
	# the table's 8:1 is no device of this machine: with no sysfs no look at a disk's device, as in tests/test_fs_monitor.py
	monkeypatch.setattr(rv, 'SYS_DEV_BLOCK_PATH', str(tmp_path / 'no_sysfs'))
	monkeypatch.setattr(rv.multiCMD, 'run_command', found.run_command)
	return found


def _cells(job):
	row = open(job.rule_path).read().splitlines()[1].split('\t')
	return row[3], row[10]


def test_a_disk_answers_to_its_device_path_too_and_auto_takes_its_uuid(job, disk):
	assert rv.get_fs_signatures(job.monitor) == ['4b1c-aa', 'backup', 'sdb1', 'sdb1', 'sdb', '/dev/sdb1']
	assert disk.asked[-1][-2:] == ['--', '/dev/sdb1']
	write_rule(job, mon_fs_signature='auto', vault_fs_signature='')
	rv.parse_rules(job.rule_path)
	assert _cells(job) == ('4b1c-aa', '4b1c-aa')
	# a row that an older release filled with the device path, as lsblk had failed once, matches: FAILS on 0.56.5, where the job then waited for good
	assert rv.check_fs_signature(job.monitor, '/dev/sdb1')


def test_a_device_path_alone_is_never_written_into_the_row(job, disk):
	# FAILS on 0.56.5: one failure of lsblk at a job's first start wrote /dev/sdb1 into its row, which matched nothing once lsblk worked again
	disk.line = None
	write_rule(job, mon_fs_signature='auto', vault_fs_signature='auto')
	rule, = rv.parse_rules(job.rule_path)
	assert (rule.mon_fs_signature, _cells(job)) == ('/dev/sdb1', ('auto', 'auto'))
	disk.line = '4b1c-aa backup sdb1 sdb1 sdb'
	# the running job goes on once lsblk works, and the next start writes the UUID
	assert rv.check_fs_signature(job.monitor, rule.mon_fs_signature)
	rv.parse_rules(job.rule_path)
	assert _cells(job) == ('4b1c-aa', '4b1c-aa')


@pytest.mark.parametrize('source', ['server:/export', 'tank/data', 'tmpfs'])
def test_a_source_that_is_no_device_is_written_as_before(source, job, disk):
	disk.source, disk.line = source, None
	write_rule(job, mon_fs_signature='auto', vault_fs_signature='auto')
	rv.parse_rules(job.rule_path)
	assert _cells(job) == (source, source)


@pytest.mark.parametrize('line', [r'4b1c-aa M\xc3\xbcller\x20\x5c1 sdb1', '4b1c-aa M\u00fcller\\x20\\x5c1 sdb1'], ids=['escaped', 'its_letters_raw'])
def test_a_label_that_is_not_ascii_matches_the_rules_cell(line, job, disk):
	# FAILS on 0.56.5: lsblk's two escaped bytes of one letter came out as two letters, so a label typed into the row never matched
	disk.line = line
	assert rv.get_fs_signatures(job.monitor)[1] == 'M\u00fcller \\1'
	assert rv.check_fs_signature(job.monitor, 'M\u00fcller \\1')


def test_a_pool_named_by_the_list_of_its_disks_is_filled_in_as_mergerfs(job, fake_pool):
	# FAILS on 0.56.5: the row got the list, 1:2, and each job on the pool waited for good once a disk was added to it
	fake_pool.add(job.vault, ['a', 'b'])
	def named(name):
		fake_pool.lines[0] = fake_pool.line(os.path.realpath(job.vault), 'fuse.mergerfs', name)
		fake_pool.write()
	named('1:2')
	write_rule(job, vault_fs_signature='auto')
	rv.parse_rules(job.rule_path)
	assert _cells(job)[1] == 'mergerfs'
	named('1:2:3')
	assert rv.check_fs_signature(job.vault, 'mergerfs')
	# a row an older release filled matches while the list stands
	assert rv.check_fs_signature(job.vault, '1:2:3') and not rv.check_fs_signature(job.vault, '1:2')
	# a list of one disk is that disk's whole path: it grows a ':' once another joins
	named('/mnt/disk1')
	assert rv.get_fs_signatures(job.vault) == ['mergerfs', '/mnt/disk1']
	# a pool with a name of its own keeps it, and answers to both
	named('pool')
	assert rv.get_fs_signatures(job.vault) == ['pool', 'mergerfs']


def test_a_mount_another_user_serves_is_known_by_its_source_alone(job, disk):
	disk.mounted_at(job.monitor, 'fuse.sshfs', '/dev/sdb1', 'rw,user_id=1234567,group_id=5,allow_other')
	assert rv.get_fs_signatures(job.monitor) == ['/dev/sdb1'] and disk.asked == []


def test_the_mount_table_is_read_once_for_a_signature(job, disk, monkeypatch):
	# FAILS on 0.56.7 as built: read for the mount that holds the path, and again for the mounts other users serve
	reads, read = [], rv.read_mount_table
	monkeypatch.setattr(rv, 'read_mount_table', lambda: reads.append(1) or read())
	assert rv.get_fs_signatures(job.monitor)[0] == '4b1c-aa' and len(reads) == 1


def test_a_pool_whose_disks_paths_hold_a_blank_is_filled_in_as_mergerfs(job, disk):
	# FAILS on 0.56.7 as built: the source, cut at the blank, showed no list, so the row got its first word
	disk.mounted_at(job.vault, 'fuse.mergerfs', '/mnt/my\\040disk1:/mnt/disk2')
	assert rv.get_fs_signatures(job.vault) == ['mergerfs', '/mnt/my']
	# a row an older release filled with that first word matches while it stands
	assert rv.check_fs_signature(job.vault, '/mnt/my') and rv.check_fs_signature(job.vault, 'mergerfs')


def test_a_filesystem_that_does_not_say_how_full_it_is_has_its_name(job, disk):
	# FAILS on 0.56.11: df asks that, and gave no name of a FUSE filesystem that answers no statfs(2), so the job was held to no disk
	disk.mounted_at(job.monitor, 'fuse.myfs', '/dev/sdb1')
	assert rv.get_fs_signatures(job.monitor) == ['4b1c-aa', 'backup', 'sdb1', 'sdb1', 'sdb', '/dev/sdb1']
	# a path that is not there lies on another's mount, and nothing names it where the table cannot be read
	assert rv.get_fs_signatures(os.path.join(job.monitor, 'gone')) == []
	disk.table.unlink()
	assert rv.get_fs_signatures(job.monitor) == []


def test_a_source_with_a_blank_is_named_by_its_first_word_as_releases_with_df_wrote_it(job, disk):
	disk.mounted_at(job.monitor, 'cifs', r'//nas/my\040share', 'rw')
	disk.line = None
	assert rv.get_fs_signatures(job.monitor) == ['//nas/my']


@pytest.mark.parametrize('point', ['the folder', 'the folder above it'])
def test_where_an_automounter_has_nothing_to_mount_no_name_is_written(job, disk, monkeypatch, point):
	# FAILS on a draft of round 0.56.12: the automounter's own name went into both cells, which the share never matches, so the job waited for good.
	# The folder is there while the share is out, and only a look at it with a slash after it has the automounter mount the share, or fails: (a direct map; an indirect one that shows its folders)
	folders = (job.monitor, job.vault)
	points = folders if point == 'the folder' else [job.root]
	autofs = ROOT + ''.join(f'{30 + n} 22 0:3{n} / {os.path.realpath(at)} rw - autofs /etc/auto.nas rw\n' for n, at in enumerate(points))
	disk.table.write_text(autofs)
	disk.line, share = None, []
	real_stat = os.stat
	def stat(path, *args, **kwargs):
		if path in [folder + '/' for folder in folders]:
			if not share:
				raise FileNotFoundError(2, 'No such file or directory', path)
			disk.table.write_text(autofs + ''.join(f'{40 + n} 22 0:4{n} / {os.path.realpath(at)} rw - nfs4 nas:/x rw\n' for n, at in enumerate(folders)))
		return real_stat(path, *args, **kwargs)
	monkeypatch.setattr(os, 'stat', stat)
	write_rule(job, mon_fs_signature='auto', vault_fs_signature='')
	said = []
	monkeypatch.setattr(rv.tl, 'teelog', lambda text, level='info', **kwargs: said.append((level, text)))
	rule, = rv.parse_rules(job.rule_path)
	assert (rule.mon_fs_signature, rule.vault_fs_signature, _cells(job)) == ('auto', 'auto', ('auto', ''))
	assert said == [('warning', f'Warning: Rule job has {what} which cannot be entered: its {cell} stays auto until a start after it can be') for what, cell in
		((f'Path Monitoring {job.monitor}', 'Monitoring File System Signature'), (f'Vault Path {job.vault}', 'Vault File System Signature'))]
	assert not rv.check_fs_signature(job.monitor, 'nas:/x')
	share.append('is back')
	assert rv.check_fs_signature(job.monitor, 'nas:/x')
	disk.table.write_text(autofs)
	rv.parse_rules(job.rule_path)
	assert _cells(job) == ('nas:/x', 'nas:/x')


def test_a_dash_in_a_row_names_no_disk_and_is_filled_in(job, disk):
	# df's word where it finds no mount, as of a nested btrfs subvolume, which releases before 0.56.12 wrote into the row. FAILS where it is taken for a name: the mount table has another, so the job waited for good
	write_rule(job, mon_fs_signature='-', vault_fs_signature='-')
	rule, = rv.parse_rules(job.rule_path)
	assert (rule.mon_fs_signature, rule.vault_fs_signature) == _cells(job) == ('4b1c-aa', '4b1c-aa')


@pytest.mark.parametrize('table', ['22 1 8:1 / /proc rw - proc proc rw\n', '22 1 0:22 / / rw - tmpfs  rw\n'], ids=['a chroot', 'a source that is blank'])
def test_a_folder_whose_mount_has_no_name_is_backed_up_and_the_row_stays_auto(job, disk, table):
	# FAILS on a draft of round 0.56.12 (blank): no name at all, which each attempt takes for a disk that cannot be told, so the job never ran
	disk.table.write_text(table)
	disk.line = None
	write_rule(job, mon_fs_signature='auto', vault_fs_signature='')
	rule, = rv.parse_rules(job.rule_path)
	assert (rule.mon_fs_signature, _cells(job)) == ('-', ('auto', '')) and rv.check_fs_signature(job.monitor, '-')
	# and a disk mounted there is another
	disk.source, disk.line = '/dev/sdb1', '4b1c-aa backup sdb1 sdb1 sdb'
	assert not rv.check_fs_signature(job.monitor, '-')


@pytest.mark.parametrize('cell', ['', 'auto', 'AUTO', ' Auto', '-'])
def test_a_cell_that_names_no_disk_reads_auto_where_the_folder_is_not_there_too(job, disk, cell):
	# FAILS on a draft of round 0.56.12 (AUTO): it stayed as it was spelled, a name that no disk has, so the job waited for good
	os.rmdir(job.monitor)
	write_rule(job, mon_fs_signature=cell)
	rule, = rv.parse_rules(job.rule_path)
	assert rule.mon_fs_signature == 'auto' and _cells(job)[0] == cell


@pytest.mark.parametrize('source', ['none', 'NONE', 'n/a'])
def test_a_source_whose_name_the_cell_reads_as_no_signature_is_not_written(job, disk, source):
	# FAILS on 0.56.7: the row got the name, which the next start read as N/A, so another filesystem mounted there was backed up with no word. The running job goes by it all the same
	disk.source, disk.line = source, None
	write_rule(job, mon_fs_signature='auto', vault_fs_signature='')
	for _ in range(2):
		rule, = rv.parse_rules(job.rule_path)
		assert (rule.mon_fs_signature, _cells(job)) == (source, ('auto', ''))
		assert rv.check_fs_signature(job.monitor, rule.mon_fs_signature)
	disk.source = 'other'
	assert not rv.check_fs_signature(job.monitor, rule.mon_fs_signature)


@pytest.mark.parametrize('column, cells', [('Monitoring File System Signature', {'mon_fs_signature': '/dev/sdb1', 'vault_fs_signature': '4b1c-aa'}),
	('Vault File System Signature', {'mon_fs_signature': 'backup', 'vault_fs_signature': '/dev/sdb1'})], ids=['the monitored folder', 'the vault'])
def test_a_cell_that_holds_a_device_path_is_said_at_each_start(job, disk, monkeypatch, column, cells):
	# FAILS on 0.56.7 (no line): the job runs on whatever disk has that name by then. Each start says it once for each such cell; a command, which reads the rules with nothing to say of them, does not
	write_rule(job, **cells)
	said = []
	monkeypatch.setattr(rv.tl, 'teelog', lambda text, level='info', **kwargs: said.append((level, text)))
	for _ in range(2):
		rule, = rv.parse_rules(job.rule_path)
		assert [line for line in said if '/dev/sdb1' in line[1]] == [('warning', f'Warning: Rule job has {column} /dev/sdb1, a device path, which another disk can have after a restart: the job runs on whatever disk has it. '
			'Write auto into that cell and restart reverberator')]
		assert _cells(job) == (cells['mon_fs_signature'], cells['vault_fs_signature'])
		said.clear()
	rv.parse_rules(job.rule_path, read_only=True)
	assert not [line for line in said if '/dev/sdb1' in line[1]]


@pytest.mark.parametrize('source, name', [(b'//nas/M\xfcller', '//nas/M\\xfcller'), ('//nas/M\u00fcller'.encode(), '//nas/M\u00fcller'), (b'a\x1b[1mb\x07', 'a?[1mb?'), (b'//nas/a\\011b\rc\\040d', '//nas/a?b?c')])
def test_a_source_that_is_no_utf_8_has_the_name_that_releases_with_df_wrote_into_the_row(job, disk, source, name):
	# FAILS on a draft of round 0.56.12: the byte came as a character that no file takes, so the row of an older release never matched, and a start wrote no job's cells back
	disk.table.write_bytes(ROOT.encode() + b'40 22 0:40 / ' + os.fsencode(os.path.realpath(job.monitor)) + b' rw - cifs ' + source + b' rw\n')
	disk.line = None
	assert rv.check_fs_signature(job.monitor, name)
	write_rule(job, mon_fs_signature='auto', vault_fs_signature='N/A')
	rv.parse_rules(job.rule_path)
	assert _cells(job)[0] == name


def test_a_folder_through_a_link_is_named_by_the_disk_that_it_leads_to(job, disk):
	# the table knows no path but the resolved one
	os.rmdir(job.vault)
	there = os.path.join(job.root, 'big')
	os.mkdir(there)
	disk.mounted_at(there, 'nfs4', 'nas:/x', 'rw')
	disk.line = None
	os.symlink(there, job.vault)
	write_rule(job, mon_fs_signature='N/A', vault_fs_signature='auto')
	rv.parse_rules(job.rule_path)
	assert _cells(job)[1] == 'nas:/x'
