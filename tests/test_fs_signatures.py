import os
import types

import pytest
import reverberator as rv
from tests.harness import write_rule

pytestmark = pytest.mark.unit

HEADER = 'UUID LABEL PARTUUID PARTLABEL WWN SERIAL MODEL NAME KNAME PKNAME'


@pytest.fixture
def disk(tmp_path, monkeypatch):
	'''Stand-ins for df and lsblk, and an empty mount table: disk.source is what df gives for every path, disk.line lsblk's line of it (None: it fails), disk.asked the commands run.'''
	found = types.SimpleNamespace(source='/dev/sdb1', line='4b1c-aa backup sdb1 sdb1 sdb', asked=[], table=tmp_path / 'mountinfo')
	found.table.write_text('22 1 8:1 / / rw - ext4 /dev/sda1 rw\n')
	monkeypatch.setattr(rv, 'MOUNTINFO_PATH', str(found.table))
	# the table's 8:1 is no device of this machine: with no sysfs no look at a disk's device, as in tests/test_fs_monitor.py
	monkeypatch.setattr(rv, 'SYS_DEV_BLOCK_PATH', str(tmp_path / 'no_sysfs'))
	def run_command(command, **kwargs):
		found.asked.append(command)
		answer = ['Filesystem', found.source] if command[0] == 'df' else None if found.line is None else [HEADER, found.line]
		return types.SimpleNamespace(returncode=0 if answer else 32, stdout=answer or [])
	monkeypatch.setattr(rv.multiCMD, 'run_command', run_command)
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


def test_a_pool_named_by_the_list_of_its_disks_is_filled_in_as_mergerfs(job, fake_pool, monkeypatch):
	# FAILS on 0.56.5: the row got the list, 1:2, and each job on the pool waited for good once a disk was added to it
	fake_pool.add(job.vault, ['a', 'b'])
	source = []
	def named(name):
		# df gives the source of the pool's mount, as the mount table names it
		source[:] = [name]
		fake_pool.lines[0] = fake_pool.line(os.path.realpath(job.vault), 'fuse.mergerfs', name)
		fake_pool.write()
	named('1:2')
	run = rv.multiCMD.run_command
	monkeypatch.setattr(rv.multiCMD, 'run_command', lambda command, **kwargs: types.SimpleNamespace(returncode=0, stdout=['Filesystem', source[0]]) if command[0] == 'df' else run(command, **kwargs))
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
	disk.table.write_text(f'22 1 8:1 / / rw - ext4 /dev/sda1 rw\n40 22 0:40 / {os.path.realpath(job.monitor)} rw - fuse.sshfs {disk.source} rw,user_id=1234567,group_id=5,allow_other\n')
	assert rv.get_fs_signatures(job.monitor) == ['/dev/sdb1'] and [command[0] for command in disk.asked] == ['df']


def test_the_mount_table_is_read_once_for_a_signature(job, disk, monkeypatch):
	# FAILS on 0.56.7 as built: read for the mount that holds the path, and again for the mounts other users serve
	reads, read = [], rv.read_mount_table
	monkeypatch.setattr(rv, 'read_mount_table', lambda: reads.append(1) or read())
	assert rv.get_fs_signatures(job.monitor)[0] == '4b1c-aa' and len(reads) == 1


def test_a_pool_whose_disks_paths_hold_a_blank_is_filled_in_as_mergerfs(job, disk):
	# FAILS on 0.56.7 as built: df's source, cut at the blank, showed no list, so the row got its first word
	disk.table.write_text(f'22 1 8:1 / / rw - ext4 /dev/sda1 rw\n40 22 0:40 / {os.path.realpath(job.vault)} rw - fuse.mergerfs /mnt/my\\040disk1:/mnt/disk2 rw,user_id=0,group_id=0,allow_other\n')
	disk.source = '/mnt/my disk1:/mnt/disk2'
	assert rv.get_fs_signatures(job.vault) == ['mergerfs', '/mnt/my']
	# a row an older release filled with that first word matches while it stands
	assert rv.check_fs_signature(job.vault, '/mnt/my') and rv.check_fs_signature(job.vault, 'mergerfs')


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
