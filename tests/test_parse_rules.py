import os
import re
import pytest
import TSVZ
import reverberator as rv
from tests.harness import write_rule, rule_row, create_job, write_fstab
from tests.test_log_text import alerting_lines
from tests.test_restore import turned_reason

pytestmark = pytest.mark.unit


def test_parse_rules_missing_file_exits(tmp_path):
	with pytest.raises(SystemExit) as exc:
		rv.parse_rules(str(tmp_path / 'nope.tsv'))
	assert exc.value.code == rv.EXIT_ALL_STOPPED


def test_parse_rules_header_only_exits(tmp_path):
	p = tmp_path / 'empty.tsv'
	p.write_text('\t'.join(rv.REVERB_RULE_TSV_HEADER) + '\n', encoding='utf-8')
	with pytest.raises(SystemExit) as exc:
		rv.parse_rules(str(p))
	assert exc.value.code == rv.EXIT_ALL_STOPPED


def test_parse_rules_blank_only_key_exits(job):
	write_rule(job)
	lines = open(job.rule_path, encoding='utf-8').read().splitlines()
	blank = '\t'.join([''] + [job.monitor, job.vault, 'N/A', '1', '86400', 'True', 'True', '0', '0', 'N/A'])
	with open(job.rule_path, 'w', encoding='utf-8') as f:
		f.write(lines[0] + '\n' + blank + '\n')
	# TSVZ skips empty unique keys, so a blank-only file is empty after parse.
	with pytest.raises(SystemExit) as exc:
		rv.parse_rules(job.rule_path)
	assert exc.value.code == rv.EXIT_ALL_STOPPED


def test_parse_rules_empty_job_name_row_dropped_keeps_valid(job):
	write_rule(job)
	lines = open(job.rule_path, encoding='utf-8').read().splitlines()
	blank = '\t'.join([''] + [job.monitor, job.vault, 'N/A', '1', '86400', 'True', 'True', '0', '0', 'N/A'])
	with open(job.rule_path, 'w', encoding='utf-8') as f:
		f.write(lines[0] + '\n' + blank + '\n' + lines[1] + '\n')
	rules = rv.parse_rules(job.rule_path)
	assert len(rules) == 1
	assert rules[0].job_name == job.job_name


def test_parse_rules_empty_monitor_ignored(job):
	write_rule(job)
	lines = open(job.rule_path, encoding='utf-8').read().splitlines()
	cols = lines[1].split('\t')
	cols[1] = ''
	open(job.rule_path, 'w', encoding='utf-8').write(lines[0] + '\n' + '\t'.join(cols) + '\n')
	assert rv.parse_rules(job.rule_path) == []


def test_parse_rules_missing_monitor_is_kept_to_wait_for(job):
	write_rule(job)
	missing = os.path.join(job.root, 'not-mounted-yet')
	text = open(job.rule_path, encoding='utf-8').read().replace(job.monitor, missing)
	open(job.rule_path, 'w', encoding='utf-8').write(text)
	rules = rv.parse_rules(job.rule_path)
	assert [rule.mon_path for rule in rules] == [missing]


def test_parse_rules_vault_subpath_of_monitor_waits(job, capsys, monkeypatch):
	# FAILS on the base: the row was left out, with one line. It is kept as written, nothing is read behind the path, and the job waits
	monkeypatch.setattr(rv, 'get_fs_signatures', lambda path: pytest.fail(f'asked behind {path}'))
	nested_vault = os.path.join(job.monitor, 'inside')
	os.makedirs(nested_vault, exist_ok=True)
	write_rule(job._replace(vault=nested_vault), mon_fs_signature='auto', vault_fs_signature='N/A')
	rule, = rv.parse_rules(job.rule_path)
	assert (rule.mon_path, rule.mon_fs_signature) == (job.monitor, 'auto')
	assert f"Warning: Rule job has Path Monitoring: {job.monitor} which leads to {os.path.realpath(job.monitor)}, which is, holds or lies in" in capsys.readouterr().out


def test_parse_rules_slugifies_job_name_in_place(job):
	write_rule(job)
	lines = open(job.rule_path, encoding='utf-8').read().splitlines()
	cols = lines[1].split('\t')
	cols[0] = 'My Job!'
	dirty_line = '\t'.join(cols)
	open(job.rule_path, 'w', encoding='utf-8').write(lines[0] + '\n' + dirty_line + '\n')
	rules = rv.parse_rules(job.rule_path)
	assert len(rules) == 1
	assert rules[0].job_name == 'my-job'
	data_rows = open(job.rule_path, encoding='utf-8').read().splitlines()[1:]
	assert dirty_line not in data_rows
	assert len(data_rows) == 1
	assert data_rows[0].split('\t')[0] == 'my-job'


def test_a_path_with_dots_in_it_is_resolved_and_the_row_keeps_it(job):
	write_rule(job)
	dirty = os.path.join(job.monitor, '..', 'monitor')
	canonical = os.path.realpath(dirty)
	assert dirty != canonical
	lines = open(job.rule_path, encoding='utf-8').read().splitlines()
	cols = lines[1].split('\t')
	cols[1] = dirty
	dirty_line = '\t'.join(cols)
	open(job.rule_path, 'w', encoding='utf-8').write(lines[0] + '\n' + dirty_line + '\n')
	rules = rv.parse_rules(job.rule_path)
	assert len(rules) == 1
	assert rules[0].mon_path == canonical
	assert open(job.rule_path, encoding='utf-8').read().splitlines()[1:] == [dirty_line]


def test_parse_rules_na_signatures_unchanged(job):
	write_rule(job, mon_fs_signature='N/A', vault_fs_signature='N/A')
	rules = rv.parse_rules(job.rule_path)
	assert rules[0].mon_fs_signature == 'N/A'
	assert rules[0].vault_fs_signature == 'N/A'


@pytest.mark.parametrize('read_only', [True, False], ids=['read_only', 'the_daemons'])
@pytest.mark.parametrize('cell', ['n/a', 'NA', 'none', ' None', 'N/a'])
def test_a_signature_cell_that_says_none_asks_for_no_disk(cell, read_only, job):
	# FAILS on 0.56.5: each was taken for the label of a disk, which no disk has, so the job waited for good
	write_rule(job, mon_fs_signature=cell, vault_fs_signature=cell)
	rule, = rv.parse_rules(job.rule_path, read_only=read_only)
	assert (rule.mon_fs_signature, rule.vault_fs_signature) == ('N/A', 'N/A') and rv.check_fs_signature(job.monitor, rule.mon_fs_signature)
	assert (_row(job)[3], _row(job)[10]) == (cell, cell)


def test_parse_rules_auto_fills_when_signatures_returned(job, monkeypatch):
	write_rule(job, mon_fs_signature='auto', vault_fs_signature='auto')
	monkeypatch.setattr(rv, 'get_fs_signatures', lambda path: ['fake-uuid'])
	rules = rv.parse_rules(job.rule_path)
	assert rules[0].mon_fs_signature == 'fake-uuid'
	assert rules[0].vault_fs_signature == 'fake-uuid'


def test_parse_rules_auto_keeps_auto_when_signatures_empty(job, monkeypatch):
	write_rule(job, mon_fs_signature='auto', vault_fs_signature='auto')
	monkeypatch.setattr(rv, 'get_fs_signatures', lambda path: [])
	rules = rv.parse_rules(job.rule_path)
	assert rules[0].mon_fs_signature == 'auto'
	assert rules[0].vault_fs_signature == 'auto'


def test_parse_rules_none_and_auto_defaults(job):
	write_rule(job)
	lines = open(job.rule_path, encoding='utf-8').read().splitlines()
	cols = lines[1].split('\t')
	# min, max, keep_one, only_sync, keep_n, size_limit
	cols[4] = 'none'
	cols[5] = 'auto'
	cols[6] = 'auto'
	cols[7] = 'none'
	cols[8] = 'none'
	cols[9] = 'auto'
	open(job.rule_path, 'w', encoding='utf-8').write(lines[0] + '\n' + '\t'.join(cols) + '\n')
	rules = rv.parse_rules(job.rule_path)
	assert rules[0].min_shapshot_time == '0'
	assert rules[0].max_shapshot_time == str(rv.DEFAULT_MAX_DELAY)
	assert rules[0].keep_one_complete_backup == str(rv.DEFAULT_KEEP_ONE_COMPLETE_BACKUP)
	assert rules[0].only_sync_attributes == str(rv.DEFAULT_ONLY_SYNC_ATTRIBUTES)
	assert rules[0].keep_n_versions == '0'
	assert rules[0].backup_size_limit == rv.DEFAULT_BACKUP_SIZE_LIMIT


@pytest.mark.parametrize('column, cells', [(4, {'': '0', 'auto': '60', 'none': '0', ' AUTO': '60', '1h': '1h', '90': '90'}), (5, {'': '86400', 'auto': '86400', 'None': '86400', '2d': '2d'}),
	(6, {'': 'True', 'auto': 'True', 'none': 'True', 'False': 'False'}), (7, {'': 'True', 'auto': 'True', 'none': 'True', 'False': 'False'}),
	(8, {'': '0', 'auto': '0', 'none': '0', '12': '12'}), (9, {'': '5%', 'auto': '5%', 'none': '0', 'NONE': '0', '9%': '9%'})])
@pytest.mark.parametrize('read_only', [True, False], ids=['read_only', 'the_daemons'])
def test_what_a_blank_cell_auto_and_none_stand_for(read_only, column, cells, job):
	# FAILS on 0.56.5 for none in Backup Size Limit, which stood for 5% there, not for no limit as in every other cell, and for a word with a blank before it. The daemon and the commands read each cell alike
	for cell, stands_for in cells.items():
		row = rule_row(job)
		row[column] = cell
		_rule_file(job, HEADER_12, row)
		rule, = rv.parse_rules(job.rule_path, read_only=read_only)
		assert (cell, rule[column]) == (cell, stands_for)
		assert _row(job)[column] == cell


def test_no_limit_is_what_none_gives_in_backup_size_limit(job):
	write_rule(job, backup_size_limit='none')
	rule, = rv.parse_rules(job.rule_path, read_only=True)
	assert rv.read_size_limits(rule.backup_size_limit) is not None and rv.get_backup_limits_from_str(rule.backup_size_limit, 1000, 1000) == (0, 0)


@pytest.mark.parametrize('cell, seconds', [('60', 60), ('0', 0), ('-5', -5), ('1h', 3600), ('1h30m', 5400), ('0.5s', 0.5), (' 90', 90), ('2 days', 172800), ('+90', 90), ('86_400', 86400), ('\u0661\u0662', 12)])
def test_snapshot_interval_cells(cell, seconds, capsys):
	# FAILS on 0.56.5, with int(): 1h was no number, and gave the default. A whole number as int() reads it goes on as it was (FAILS on 0.56.7 as built for +90, 86_400 and another script's digits)
	assert rv.read_snapshot_interval(cell, 'Minium', 'j', 60) == seconds
	assert 'invalid' not in capsys.readouterr().out


@pytest.mark.parametrize('cell', ['1M', 'soon', '1e3', '--5', '-1h'])
def test_a_snapshot_interval_that_cannot_be_read_gives_the_default_with_one_error(cell, capsys):
	assert rv.read_snapshot_interval(cell, 'Maximum', 'j', 86400) == 86400
	out = capsys.readouterr().out
	assert out.count('Error: ') == 1 and f'Rule j has invalid Maximum snapshot interval value: {cell}; use a duration like 90, 45s, 30m or 1h' in out and 'Running with 86400 s' in out


def test_parse_rules_min_and_keep_n_auto(job):
	write_rule(job)
	lines = open(job.rule_path, encoding='utf-8').read().splitlines()
	cols = lines[1].split('\t')
	cols[4] = 'auto'
	cols[8] = 'auto'
	open(job.rule_path, 'w', encoding='utf-8').write(lines[0] + '\n' + '\t'.join(cols) + '\n')
	rules = rv.parse_rules(job.rule_path)
	assert rules[0].min_shapshot_time == str(rv.DEFAULT_SNAPSHOT_DELAY)
	assert rules[0].keep_n_versions == str(rv.DEFAULT_KEEP_N_VERSIONS)


def test_parse_rules_tsvz_defaults_fill_blank_min(job):
	write_rule(job)
	lines = open(job.rule_path, encoding='utf-8').read().splitlines()
	cols = lines[1].split('\t')
	cols[4] = ''
	defaults = [''] * len(cols)
	defaults[0] = TSVZ.DEFAULTS_INDICATOR_KEY
	defaults[4] = '60'
	with open(job.rule_path, 'w', encoding='utf-8') as f:
		f.write(lines[0] + '\n')
		f.write('\t'.join(defaults) + '\n')
		f.write('\t'.join(cols) + '\n')
	rules = rv.parse_rules(job.rule_path)
	assert len(rules) == 1
	assert rules[0].min_shapshot_time == '60'


OLD_HEADER_LINE = ('Job Name (Unique Key)\tPath Monitoring\tVault Path\tMonitoring File System Signature\t'
	'Minium snapshot interval\tMaximum snapshot interval\tKeep 1 Compelete Backup\t'
	'Only Sync Attributes (permissions) \tKeep N versions\tBackup Size Limit\tVault File System Signature')


def _old_rule_file(job, newline='\n'):
	lines = [
		OLD_HEADER_LINE,
		'# The name for the Job\t' + '\t'.join(['d'] * 10),
		'# need to be unique\t' + '\t'.join(['e'] * 10),
		'#_defaults_#\t\t/var/reverbs/\tauto\t60\t86400\tTrue\tTrue\t0\t5%,i5%\tauto',
		'\t'.join(rule_row(job)[:11]),
	]
	with open(job.rule_path, 'w', newline='') as f:
		f.write(newline.join(lines) + newline)
	return lines


@pytest.mark.parametrize('newline', ['\n', '\r\n'])
def test_a_rule_file_of_11_columns_is_read_as_it_is_and_left_so(newline, job, monkeypatch, capsys):
	# FAILS on 0.56.5: the header and the two comment rows were written anew, with a twelfth column. The rows are read by position, so a twelfth cell counts under any header
	_asking(monkeypatch)
	_old_rule_file(job, newline)
	before = open(job.rule_path, newline='').read()
	assert rv.parse_rules(job.rule_path)[0].skip_list_file == ''
	assert open(job.rule_path, newline='').read() == before
	with open(job.rule_path, 'a', newline='') as f:
		f.write('\t'.join(['more', job.monitor, job.vault, 'auto', *[''] * 6, 'N/A', 'skip.txt']) + newline)
	assert [rule.skip_list_file for rule in rv.parse_rules(job.rule_path)] == ['', 'skip.txt']
	assert open(job.rule_path, newline='').read() == before + '\t'.join(['more', job.monitor, job.vault, 'fake-uuid', *[''] * 6, 'N/A', 'skip.txt']) + newline
	assert 'Header mismatch' not in capsys.readouterr().out


def test_parse_rules_skip_list_value_survives_write_back(job, monkeypatch):
	_asking(monkeypatch)
	_old_rule_file(job)
	rv.parse_rules(job.rule_path)
	with open(job.rule_path, 'a') as f:
		f.write('\t'.join(rule_row(job, mon_fs_signature='auto', skip_list_file='skip.txt')) + '\n')
	assert rv.parse_rules(job.rule_path)[0].skip_list_file == 'skip.txt'
	# the row was written back with its signature; reading it again keeps the value
	assert _row(job, 5)[3] == 'fake-uuid'
	assert rv.parse_rules(job.rule_path)[0].skip_list_file == 'skip.txt'


def test_parse_rules_defaults_row_fills_skip_list_and_none_opts_out(job, tmp_path):
	other = create_job(str(tmp_path / 'other'), 'other')
	rows = [
		'\t'.join(rv.REVERB_RULE_TSV_HEADER),
		'\t'.join(['#_defaults_#'] + [''] * 10 + ['shared.txt']),
		'\t'.join(rule_row(job)),
		'\t'.join(rule_row(other, skip_list_file='none')),
	]
	open(job.rule_path, 'w').write('\n'.join(rows) + '\n')
	by_name = {rule.job_name: rule for rule in rv.parse_rules(job.rule_path)}
	assert by_name[job.job_name].skip_list_file == 'shared.txt'
	assert by_name['other'].skip_list_file == 'none'


def test_resolve_skip_list_path(tmp_path):
	rule = str(tmp_path / 'rules' / 'r.tsv')
	assert rv.resolve_skip_list_path('skip.txt', rule) == str(tmp_path / 'rules' / 'skip.txt')
	assert rv.resolve_skip_list_path('../s/skip.txt', rule) == str(tmp_path / 's' / 'skip.txt')
	assert rv.resolve_skip_list_path('/etc/skip', rule) == '/etc/skip'
	for cell in ('', '  ', 'auto', 'none', 'None ', 'AUTO'):
		assert rv.resolve_skip_list_path(cell, rule) is None


def test_sample_rule_file_has_all_15_columns(tmp_path):
	path = tmp_path / 'sample.tsv'
	path.write_text(rv.SAMPLE_REVERB_RULE_FILE.strip() + '\n')
	lines = path.read_text().splitlines()
	assert [cell.strip() for cell in lines[0].split('\t')] == rv.REVERB_RULE_TSV_HEADER
	# columns 14 and 15 are accepted with any value, and nothing reads them: they have no text
	assert [len(line.split('\t')) for line in lines[1:3]] == [13, 13]


def test_a_row_is_written_back_through_a_link_to_the_rule_file(job, tmp_path, monkeypatch):
	_asking(monkeypatch)
	write_rule(job, mon_fs_signature='auto')
	real = tmp_path / 'real.tsv'
	os.replace(job.rule_path, real)
	os.symlink(real, job.rule_path)
	rv.parse_rules(job.rule_path)
	assert os.path.islink(job.rule_path) and _row(job)[3] == 'fake-uuid'


def test_parse_rules_survives_a_row_it_cannot_write_back(job, monkeypatch, capsys):
	_asking(monkeypatch)
	write_rule(job, mon_fs_signature='auto')
	before = open(job.rule_path, newline='').read()
	def deny(*args, **kwargs):
		raise PermissionError('read-only')
	monkeypatch.setattr(rv.tempfile, 'mkstemp', deny)
	rules = rv.parse_rules(job.rule_path)
	assert [(rule.job_name, rule.mon_fs_signature) for rule in rules] == [(job.job_name, 'fake-uuid')]
	assert open(job.rule_path, newline='').read() == before
	assert f'Warning: Cannot write the filled in rows back to {job.rule_path} (read-only)' in capsys.readouterr().out


def _asking(monkeypatch):
	asked = []
	monkeypatch.setattr(rv, 'get_fs_signatures', lambda path: asked.append(path) or ['fake-uuid'])
	return asked


@pytest.mark.parametrize('kind', ['non_utf8_comment', 'gzip'])
def test_parse_rules_survives_rule_file_it_cannot_decode(job, capsys, kind, monkeypatch):
	# TSVZ reads these, but the write-back reads the file as UTF-8 text
	_asking(monkeypatch)
	lines = _old_rule_file(job)
	lines[-1] = '\t'.join(rule_row(job, mon_fs_signature='auto')[:11])
	if kind == 'gzip':
		import gzip
		rule_path = job.rule_path + '.gz'
		with gzip.open(rule_path, 'wb') as f:
			f.write(('\n'.join(lines) + '\n').encode())
		os.remove(job.rule_path)
	else:
		rule_path = job.rule_path
		with open(rule_path, 'wb') as f:
			f.write(('\n'.join(lines[:3]) + '\n').encode() + b'# caf\xe9\n' + ('\n'.join(lines[3:]) + '\n').encode())
	before = open(rule_path, 'rb').read()
	rules = rv.parse_rules(rule_path)
	assert [rule.job_name for rule in rules] == [job.job_name]
	assert open(rule_path, 'rb').read() == before
	assert 'Cannot write the filled in rows back' in capsys.readouterr().out


def test_parse_rules_write_back_rewrites_the_row_in_place(job, monkeypatch):
	_asking(monkeypatch)
	write_rule(job, mon_fs_signature='auto')
	before = open(job.rule_path).read().splitlines()
	rv.parse_rules(job.rule_path)
	rv.parse_rules(job.rule_path)
	after = open(job.rule_path).read().splitlines()
	assert len(after) == len(before)
	assert after[1].split('\t')[3] == 'fake-uuid'


def _row(job, number=1):
	return open(job.rule_path, encoding='utf-8').read().splitlines()[number].split('\t')


def test_a_row_gets_back_only_what_the_daemon_found_and_goes_on_following_the_defaults_row(job, monkeypatch):
	# FAILS on 0.56.5: each blank or auto cell was written over with its value, so the defaults row reached a job once, at its first start
	_asking(monkeypatch)
	defaults = lambda **cells: '\t'.join({0: '#_defaults_#', 2: '/elsewhere', 4: '5', 8: '7', 9: '9%', **{int(k[1:]): v for k, v in cells.items()}}.get(i, '') for i in range(12))
	row = [job.job_name, job.monitor, job.vault, 'auto', '', 'auto', '', 'none', '', '', '', '']
	_rule_file(job, HEADER_12, defaults(), row)
	rule, = rv.parse_rules(job.rule_path)
	assert (rule.min_shapshot_time, rule.max_shapshot_time, rule.keep_n_versions, rule.backup_size_limit) == ('5', '86400', '7', '9%')
	assert _row(job, 2) == [job.job_name, job.monitor, job.vault, 'fake-uuid', '', 'auto', '', 'none', '', '', 'fake-uuid', '']
	# the defaults row is edited, and the job follows it at the next start
	_rule_file(job, HEADER_12, defaults(c8='30', c9='500G'), _row(job, 2))
	rule, = rv.parse_rules(job.rule_path)
	assert (rule.min_shapshot_time, rule.keep_n_versions, rule.backup_size_limit) == ('5', '30', '500G')


@pytest.mark.parametrize('cells, written', [(3, 11), (11, 11), (12, 12), (13, 13), (15, 15), (17, 17)])
def test_a_row_keeps_its_number_of_cells_but_for_those_the_daemon_found(cells, written, job, monkeypatch):
	# FAILS on 0.56.5 for 3 and 11 cells: such a row came out with 12
	_asking(monkeypatch)
	row = (rule_row(job, mon_fs_signature='auto', vault_fs_signature='auto') + ['1d', '20', '4', 'a note', 'another'])[:cells]
	_rule_file(job, HEADER_12, row)
	first, = rv.parse_rules(job.rule_path)
	assert _row(job) == [*row[:3], 'fake-uuid', *(row[4:10] or [''] * 6), 'fake-uuid', *row[11:]] and len(_row(job)) == written
	assert rv.parse_rules(job.rule_path) == [first]


@pytest.mark.parametrize('signature', ['N/A', 'none', '4b1c', 'auto'])
def test_a_vault_path_the_defaults_row_gives_is_written_into_the_jobs_row(signature, job, monkeypatch, tmp_path):
	# FAILS on a draft that wrote the Vault Path with a signature it had found, and with that alone: a later edit of the defaults row began the job anew in another vault. With [auto] the folder is
	# not there yet, so no signature is found either. Else the defaults row names the disk of that path, or that none is asked for: it goes into the row beside it, as the next edit of the defaults row
	# names another disk (with [N/A] and [none] FAILS on 0.56.7 as built: the path alone went into the row, and the job then waited for the new disk at the old path)
	asked = _asking(monkeypatch)
	vault = str(tmp_path / 'later' / 'vaults') if signature == 'auto' else job.vault
	row = [job.job_name, job.monitor]
	_rule_file(job, HEADER_12, ['#_defaults_#', '', vault, 'N/A', *[''] * 6, signature], row)
	rule, = rv.parse_rules(job.rule_path)
	written = {'N/A': 'N/A', 'none': 'N/A', '4b1c': '4b1c'}.get(signature)
	assert (rule.vault_path, _row(job, 2), asked) == (vault, [*row, vault, *([*[''] * 7, written] if written else [])], [])
	_rule_file(job, HEADER_12, ['#_defaults_#', '', '/elsewhere', 'N/A', *[''] * 6, '5e2f' if written else signature], _row(job, 2))
	again, = rv.parse_rules(job.rule_path)
	assert (again.vault_path, again.vault_fs_signature) == (vault, rule.vault_fs_signature)


@pytest.mark.parametrize('typed', ['none', 'n/a'])
def test_a_rows_own_word_for_no_disk_stays_as_typed_beside_a_vault_path_the_defaults_row_gives(typed, job, monkeypatch):
	# FAILS without its line: the row's own word was written anew as N/A, though only the path came from the defaults row
	_asking(monkeypatch)
	row = [job.job_name, job.monitor, *[''] * 8, typed]
	_rule_file(job, HEADER_12, ['#_defaults_#', '', job.vault, 'N/A', *[''] * 6, '4b1c'], row)
	rule, = rv.parse_rules(job.rule_path)
	assert (rule.vault_fs_signature, _row(job, 2)) == ('N/A', [*row[:2], job.vault, *row[3:]])


def test_parse_rules_slugified_name_does_not_spawn_a_second_job(job):
	row = rule_row(job)
	row[0] = 'My Job'
	open(job.rule_path, 'w').write('\t'.join(rv.REVERB_RULE_TSV_HEADER) + '\n' + '\t'.join(row) + '\n')
	assert [rule.job_name for rule in rv.parse_rules(job.rule_path)] == ['my-job']
	assert [rule.job_name for rule in rv.parse_rules(job.rule_path)] == ['my-job']
	assert 'My Job' not in open(job.rule_path).read()


def test_parse_rules_never_rewrites_a_row_whose_name_collides(job, monkeypatch):
	_asking(monkeypatch)
	twin = rule_row(job, mon_fs_signature='auto')
	twin[0] = 'JOB'
	write_rule(job, mon_fs_signature='auto', extra_rows=[twin])
	before = open(job.rule_path).read()
	assert len(rv.parse_rules(job.rule_path)) == 2
	assert open(job.rule_path).read() == before


def test_rewrite_rule_rows_keeps_other_lines_byte_for_byte(tmp_path):
	path = tmp_path / 'rule.tsv'
	path.write_bytes(b'head\tx\r\n# comment\t\r\nA\t1\r\n\r\nB\t2\r\nA\t3\r\nlast\t9')
	rv.rewrite_rule_rows(str(path), {'A': {1: '7'}}, path.read_bytes())
	assert path.read_bytes() == b'head\tx\r\n# comment\t\r\nA\t1\r\n\r\nB\t2\r\nA\t7\r\nlast\t9'


@pytest.mark.parametrize('edited', ['the cell that is filled in', 'another cell of the row', 'the row taken out', 'a second row of its name', 'a line above it', "another job's row"])
def test_a_row_edited_while_its_disk_is_asked_is_left_as_it_is(edited, job, monkeypatch):
	# FAILS on 0.56.7 at the cell that is filled in: the UUID was written over the word just typed there. A row that no longer reads as it was read is the operator's, whichever cell was edited; an edit of another line
	# keeps nothing from being filled in, as before
	other = rule_row(job._replace(job_name='other'), vault_fs_signature='N/A')
	write_rule(job, mon_fs_signature='auto', extra_rows=[other])
	head, row, last = open(job.rule_path, encoding='utf-8').read().splitlines()
	def with_cell(line, column, cell):
		cells = line.split('\t')
		cells[column] = cell
		return '\t'.join(cells)
	mine = with_cell(row, 3, 'fake-uuid')
	after, kept = {
		'the cell that is filled in': ([head, with_cell(row, 3, 'its-label'), last], [head, with_cell(row, 3, 'its-label'), last]),
		'another cell of the row': ([head, with_cell(row, 8, '7'), last], [head, with_cell(row, 8, '7'), last]),
		'the row taken out': ([head, last], [head, last]),
		'a second row of its name': ([head, row, last, with_cell(row, 8, '7')], [head, row, last, with_cell(row, 8, '7')]),
		'a line above it': ([head, '# mine', row, last], [head, '# mine', mine, last]),
		"another job's row": ([head, row, with_cell(last, 8, '7')], [head, mine, with_cell(last, 8, '7')]),
	}[edited]
	def asked(path):
		with open(job.rule_path, 'w', encoding='utf-8') as f:
			f.write('\n'.join(after) + '\n')
		return ['fake-uuid']
	monkeypatch.setattr(rv, 'get_fs_signatures', asked)
	assert rv.parse_rules(job.rule_path)[0].mon_fs_signature == 'fake-uuid'
	assert open(job.rule_path, encoding='utf-8').read().splitlines() == kept


def test_parse_rules_missing_file_leaves_a_marker_line(tmp_path, capsys):
	with pytest.raises(SystemExit) as exc:
		rv.parse_rules(str(tmp_path / 'nope.tsv'))
	assert exc.value.code == rv.EXIT_ALL_STOPPED
	captured = capsys.readouterr()
	assert 'reverberator EXITING with error: rule file' in captured.out + captured.err


HEADER_12 = '\t'.join(rv.REVERB_RULE_TSV_HEADER[:12])
HEADER_14 = '\t'.join(rv.REVERB_RULE_TSV_HEADER)


def _rule_file(job, header, *rows):
	with open(job.rule_path, 'w', newline='') as f:
		f.write('\n'.join([header] + [row if isinstance(row, str) else '\t'.join(row) for row in rows]) + '\n')


def test_a_12_column_rule_file_is_read_as_it_is(job, capsys):
	_rule_file(job, HEADER_12, rule_row(job))
	before = open(job.rule_path, newline='').read()
	rule, = rv.parse_rules(job.rule_path)
	assert (rule.full_comparison_interval, rule.chain_length) == ('', '')
	assert open(job.rule_path, newline='').read() == before
	# the file's own header was passed, so TSVZ found no mismatch
	assert 'Header mismatch' not in capsys.readouterr().out


def test_new_cells_under_a_12_column_header_are_read(job):
	_rule_file(job, HEADER_12, rule_row(job) + ['12h', '20'])
	rule, = rv.parse_rules(job.rule_path)
	assert (rule.full_comparison_interval, rule.chain_length) == ('12h', '20')


@pytest.mark.parametrize('header', [HEADER_12, HEADER_14])
def test_rows_with_trailing_tabs_or_fewer_cells_are_read(job, tmp_path, header):
	other = create_job(str(tmp_path / 'other'), 'other')
	_rule_file(job, header, '\t'.join(rule_row(job) + ['1d', '', '', '']), '\t'.join(rule_row(other)[:11]))
	by_name = {rule.job_name: rule for rule in rv.parse_rules(job.rule_path)}
	assert (by_name[job.job_name].full_comparison_interval, by_name[job.job_name].chain_length) == ('1d', '')
	assert (by_name['other'].full_comparison_interval, by_name['other'].chain_length) == ('', '')


def test_a_defaults_row_of_11_cells_still_fills_and_leaves_the_new_fields_blank(job):
	_rule_file(job, HEADER_12, '#_defaults_#\t\t/var/reverbs/\tauto\t60\t86400\tTrue\tTrue\t0\t5%,i5%\tauto',
		rule_row(job, min_snapshot=''))
	rule, = rv.parse_rules(job.rule_path)
	assert rule.min_shapshot_time == '60' and (rule.full_comparison_interval, rule.chain_length) == ('', '')


def test_a_defaults_row_can_set_the_new_columns(job):
	_rule_file(job, HEADER_14, '\t'.join(['#_defaults_#'] + [''] * 11 + ['1d', '20']), rule_row(job))
	rule, = rv.parse_rules(job.rule_path)
	assert (rule.full_comparison_interval, rule.chain_length) == ('1d', '20')


@pytest.mark.parametrize('header', ['\t'.join(rv.REVERB_RULE_TSV_HEADER[:11]), HEADER_12 + ' \r', HEADER_14, '\t'.join(['x'] * 12), 'name\tfolder\tvault', '# my jobs', '', '\t\t', 'caf\xe9\t\x00'],
	ids=['11', '12_with_a_blank', '15', 'other_names', '3', 'a_comment', 'blank', 'tabs', 'odd_bytes'])
def test_a_first_line_of_any_form_is_the_header_and_makes_no_dump(header, job, capsys):
	# FAILS on 0.56.5 for each but the second and third: TSVZ's `Header mismatch: [...] != [...]`, with no job and no level, came at every start
	with open(job.rule_path, 'wb') as f:
		f.write(header.encode('latin-1') + b'\n' + '\t'.join(rule_row(job)).encode() + b'\n')
	for read_only in (True, False):
		assert [rule.job_name for rule in rv.parse_rules(job.rule_path, read_only=read_only)] == [job.job_name]
	assert 'Header mismatch' not in capsys.readouterr().out


@pytest.mark.parametrize('text, seconds', [('1d', 86400), ('1h30m', 5400), ('90', 90), ('1.5h', 5400), (' 2m 5S ', 125),
	('1w', 604800), ('2 weeks', 1209600), ('30min', 1800), ('2 hours', 7200), ('1 day', 86400), ('5sec', 5), ('1hr', 3600),
	('1H30Min', 5400), ('1 h 30 min', 5400), ('3 DAYS', 259200), ('1 minute 1 second', 61), ('2hrs', 7200), ('4 mins', 240)])
def test_parse_duration(text, seconds):
	assert rv.parse_duration(text) == seconds


@pytest.mark.parametrize('text', ['', ' ', '-5', '+5', 'h', '12hh', '1d-2h', 'soon', '1e3', '1M', '1h30M', '1 30m', '1\u00a02h',
	'1 5', '1d 2', '1hm', '9' * 400 + 'd', '9' * 400, '1 w d'])
def test_parse_duration_rejects(text):
	with pytest.raises(ValueError):
		rv.parse_duration(text)


@pytest.mark.parametrize('cell, seconds', [('', 0), ('0', 0), (' none ', 0), ('OFF', 0), ('auto', 0), ('1d', 86400),
	('12h', 43200), ('30m', 1800), ('45s', 45), ('1w', 604800), ('2 hours', 7200), (' 1D ', 86400), ('90', 90), ('1h 30m', 5400), ('1.5h', 5400)])
def test_full_comparison_interval_cells(cell, seconds, capsys):
	assert rv.read_full_comparison_interval(cell, 'j') == seconds
	assert 'Full Comparison Interval' not in capsys.readouterr().out


@pytest.mark.parametrize('cell', ['1M', 'soon', '-5', '12hh', 'h', '1d-2h', '1 30m'])
def test_a_bad_full_comparison_interval_is_off_with_an_error(cell, capsys):
	assert rv.read_full_comparison_interval(cell, 'j') == 0
	out = capsys.readouterr().out
	assert 'Full Comparison Interval' in out and '1d, 12h, 30m or 45s' in out


def _stopped(out):
	'''{line number: reason} of the markers in out that name a line of the rule file.'''
	return {int(number): reason for number, reason in re.findall(r'reverberator job line-(\d+) STOPPED: line \1 of \S+ makes no job: (.*)', out)}


@pytest.mark.parametrize('first', ['header', 'job'])
def test_a_line_that_makes_no_job_is_named_with_its_number(first, job, tmp_path, capsys):
	# FAILS on 0.56.5: the line with blanks for tabs, the one with no name, the bare name and a job on the first line went by with no word (two of them with a WARNING that no alert takes); each is a STOPPED marker now, as a
	# stopped job has. What is no mistake is not named: a comment, one set in, a line of tabs, a short line whose name stands on a later one, a header below a comment
	good = rule_row(job)
	of = lambda name, *cells: '\t'.join([name, *cells])
	_rule_file(job, HEADER_12 if first == 'header' else '\t'.join(good), '# a comment', '', '  # a note set in', '\t' * 11, of('early'), '\t'.join(['early', *good[1:]]), f'docs    {job.monitor}    {job.vault}', of('', *good[1:]), of('bare'),
		of('no-path', '', job.vault), of('no-vault', job.monitor), 'Job Name (Unique Key)\tPath Monitoring\tVault Path', '\t'.join(['last', *good[1:]]))
	before = open(job.rule_path).read()
	assert [rule.job_name for rule in rv.parse_rules(job.rule_path, read_only=True)] == ['early', 'last']
	assert 'STOPPED' not in capsys.readouterr().out
	assert [rule.job_name for rule in rv.parse_rules(job.rule_path)] == ['early', 'last']
	said = _stopped(capsys.readouterr().out)
	tabs, blank = 'nothing stands after its first cell, and cells are split by tabs, not blanks', 'is blank, and no #_defaults_# row above it gives one'
	assert said == {**({} if first == 'header' else {1: 'the first line is read as the header, which starts with Job Name'}),
		8: tabs, 9: 'its Job Name is blank', 10: tabs, 11: f'its Path Monitoring {blank}', 12: f'its Vault Path {blank}'}
	assert open(job.rule_path).read() == before


HEADER_JOB = 'the first line is read as the header, which starts with Job Name'


@pytest.mark.parametrize('name, first, told', [
	('rules.tsv', '#_defaults_#\t\t/v', 'the first line is read as the header, so its #_defaults_# row is not used: the header line has to stand above it'),
	('rules.tsv', 'docs\t/srv/docs\t/v', HEADER_JOB), ('rules.tsv', 'docs    /srv/docs    /v', HEADER_JOB), ('rules.csv', 'docs,/srv/docs,/v', HEADER_JOB), ('rules.psv', 'docs|/srv/docs|/v', HEADER_JOB),
	('rules.tsv', '  # the jobs of /srv /home', None), ('rules.tsv', '\ufeff# the jobs of /srv and /home', None), ('rules.tsv', 'Job\tFolder / path\tVault / folder', None), ('rules.tsv', '#docs\t/srv/docs\t/v', None),
	('rules.tsv', 'docs\trelative\t/v', None),
	], ids=['a_defaults_row', 'a_job', 'a_job_split_by_blanks', 'a_job_of_a_csv', 'a_job_of_a_psv', 'a_comment_set_in', 'a_comment_behind_a_mark', 'column_names_with_a_slash', 'a_comment', 'a_relative_path'])
def test_the_first_line_is_named_where_it_is_a_job_or_the_defaults_row(name, first, told, job, capsys):
	# FAILS on 0.56.7 as built: the defaults row went by with no word, a comment set in or behind a byte order mark and column names of one's own were taken for a job, and a job on line 1 of a .csv or .psv file was not named
	mark = {'rules.tsv': '\t', 'rules.csv': ',', 'rules.psv': '|'}[name]
	path = os.path.join(job.root, name)
	open(path, 'w', encoding='utf-8').write(first + '\n' + mark.join(rule_row(job)) + '\n')
	assert [rule.job_name for rule in rv.parse_rules(path)] == [job.job_name]
	assert _stopped(capsys.readouterr().out) == ({1: told} if told else {})


@pytest.mark.parametrize('column', [1, 2], ids=['path_monitoring', 'vault_path'])
def test_a_defaults_row_below_a_job_gives_it_nothing(column, job, capsys):
	# as TSVZ reads it: a defaults row fills the lines below it
	row = rule_row(job)
	row[column] = ''
	_rule_file(job, HEADER_12, row, ['#_defaults_#', job.monitor, job.vault], ['late', *row[1:]])
	assert [rule.job_name for rule in rv.parse_rules(job.rule_path)] == ['late']
	assert _stopped(capsys.readouterr().out) == {2: f'its {rv.REVERB_RULE_TSV_HEADER[column]} is blank, and no #_defaults_# row above it gives one'}


def test_each_line_named_matches_the_alerts(job, capsys):
	_rule_file(job, HEADER_12, rule_row(job), 'docs /srv/docs /mnt/v')
	rv.parse_rules(job.rule_path)
	line, = (line for line in capsys.readouterr().out.splitlines() if 'STOPPED' in line)
	assert alerting_lines(line) == [line]


@pytest.mark.parametrize('name', ['rules.csv', 'rules.psv'])
def test_a_rule_file_split_by_another_mark_is_read_as_before(name, job, capsys):
	# TSVZ takes the mark from the file's name; no line of such a file is taken for one with blanks for tabs
	mark = ',' if name.endswith('csv') else '|'
	path = os.path.join(job.root, name)
	open(path, 'w').write(''.join(mark.join(cells) + '\n' for cells in (rv.REVERB_RULE_TSV_HEADER[:12], rule_row(job))))
	assert [rule.mon_path for rule in rv.parse_rules(path)] == [job.monitor]
	assert 'STOPPED' not in capsys.readouterr().out


def _defaults_file(job, header, defaults, *rows):
	_rule_file(job, header, '\t'.join(defaults), *rows)


def test_a_row_written_back_never_writes_the_defaults_rows_new_columns(job, monkeypatch):
	_asking(monkeypatch)
	_defaults_file(job, HEADER_14, ['#_defaults_#'] + [''] * 11 + ['1d', '20'], rule_row(job, mon_fs_signature='auto'))
	rule, = rv.parse_rules(job.rule_path)
	assert (rule.full_comparison_interval, rule.chain_length) == ('1d', '20')
	row = open(job.rule_path).read().splitlines()[2].split('\t')
	assert row[3] == 'fake-uuid' and len(row) == 12
	# the defaults row changes, and the job follows it
	_defaults_file(job, HEADER_14, ['#_defaults_#'] + [''] * 11 + ['2d', '30'], *open(job.rule_path).read().splitlines()[2:])
	rule, = rv.parse_rules(job.rule_path)
	assert (rule.full_comparison_interval, rule.chain_length) == ('2d', '30')


def test_a_row_written_back_gets_the_defaults_rows_vault_path_and_signature_together(job, monkeypatch):
	_asking(monkeypatch)
	row = rule_row(job, vault_fs_signature='')
	row[2] = ''
	_defaults_file(job, HEADER_12, ['#_defaults_#', '', job.vault] + [''] * 7 + ['auto'], '\t'.join(row))
	rule, = rv.parse_rules(job.rule_path)
	written = open(job.rule_path).read().splitlines()[2].split('\t')
	assert rule.vault_path == job.vault and len(written) == 12
	assert written[2] == job.vault and written[10] == rule.vault_fs_signature == 'fake-uuid'


def test_a_stub_line_whose_name_differs_by_a_leading_space_does_not_cost_the_job_its_row(job, monkeypatch):
	_asking(monkeypatch)
	_rule_file(job, HEADER_12, rule_row(job, mon_fs_signature='auto'), ' ' + job.job_name + '\t' * 9 + 'note')
	first, = rv.parse_rules(job.rule_path)
	lines = open(job.rule_path).read().splitlines()
	assert lines[1].split('\t')[:3] == [job.job_name, job.monitor, job.vault] and lines[2].endswith('\tnote')
	again, = rv.parse_rules(job.rule_path)
	assert again == first


def test_a_valid_leading_space_row_is_not_overwritten_by_a_later_stub_line(job, monkeypatch):
	_asking(monkeypatch)
	row = rule_row(job, mon_fs_signature='auto')
	row[0] = ' ' + job.job_name
	_rule_file(job, HEADER_12, row, job.job_name + '\t' * 9 + 'note')
	rules = rv.parse_rules(job.rule_path)
	lines = open(job.rule_path).read().splitlines()
	assert [rule.job_name for rule in rules] == [job.job_name]
	# the cleaned name is not written over the cell: the stub line already carries it
	assert lines[1].split('\t')[:4] == [' ' + job.job_name, job.monitor, job.vault, 'fake-uuid'] and lines[2].endswith('\tnote')
	again = rv.parse_rules(job.rule_path)
	assert again == rules


def test_a_job_name_written_with_a_leading_space_is_matched_when_written_back(job, capsys, monkeypatch):
	_asking(monkeypatch)
	row = rule_row(job, mon_fs_signature='auto')
	row[0] = ' ' + row[0]
	_rule_file(job, HEADER_12, row)
	rv.parse_rules(job.rule_path)
	written = open(job.rule_path).read().splitlines()[1].split('\t')
	assert (written[0], written[3]) == (job.job_name, 'fake-uuid')
	capsys.readouterr()
	rv.parse_rules(job.rule_path)
	assert 'dirty Job Name' not in capsys.readouterr().out


@pytest.mark.parametrize('where', ['missing', 'under a file'])
def test_parse_rules_makes_no_vault_path_and_keeps_its_signature_auto(job, monkeypatch, where):
	if where == 'under a file':
		open(os.path.join(job.root, 'blocker'), 'w').write('x')
		vault = os.path.join(job.root, 'blocker', 'vault')
	else:
		vault = os.path.join(job.root, 'pool', 'reverbs')
	row = rule_row(job, mon_fs_signature='auto', vault_fs_signature='auto')
	row[2] = vault
	with open(job.rule_path, 'w') as f:
		f.write('\t'.join(rv.REVERB_RULE_TSV_HEADER) + '\n' + '\t'.join(row) + '\n')
	asked = _asking(monkeypatch)
	rule, = rv.parse_rules(job.rule_path)
	written = open(job.rule_path).read().splitlines()[1].split('\t')
	assert rule.vault_fs_signature == 'auto' and vault not in asked and not os.path.lexists(vault)
	# the row is still written back for the cell filled
	assert (written[3], written[10]) == ('fake-uuid', 'auto')


def test_parse_rules_fills_the_vault_signature_only_once_its_fstab_mount_is_mounted(job, fake_pool, monkeypatch):
	write_fstab(job.vault)
	write_rule(job, vault_fs_signature='auto')
	asked = _asking(monkeypatch)
	rule, = rv.parse_rules(job.rule_path)
	assert rule.vault_fs_signature == 'auto' and job.vault not in asked
	fake_pool.add_mount(job.vault)
	rule, = rv.parse_rules(job.rule_path)
	assert rule.vault_fs_signature == 'fake-uuid'


def test_parse_rules_fills_no_vault_signature_on_a_pool_missing_a_disk(job, fake_pool, monkeypatch):
	a, _ = fake_pool.add(job.vault, ['a', 'b'])
	fake_pool.drop(a)
	write_rule(job, vault_fs_signature='auto')
	asked = _asking(monkeypatch)
	rule, = rv.parse_rules(job.rule_path)
	assert rule.vault_fs_signature == 'auto' and job.vault not in asked


def _write_auto_monitor(job, monitor):
	row = rule_row(job, mon_fs_signature='auto')
	row[1] = monitor
	with open(job.rule_path, 'w') as f:
		f.write('\t'.join(rv.REVERB_RULE_TSV_HEADER) + '\n' + '\t'.join(row) + '\n')


def test_parse_rules_fills_the_monitoring_signature_only_once_its_fstab_mount_is_mounted(job, fake_pool, monkeypatch, capsys):
	# a bare folder under an unmounted mount point is the root disk's: its signature would never match the disk
	write_fstab(job.monitor)
	write_rule(job, mon_fs_signature='auto')
	asked = _asking(monkeypatch)
	capsys.readouterr()
	rule, = rv.parse_rules(job.rule_path)
	out = capsys.readouterr()
	text = out.out + out.err
	assert rule.mon_fs_signature == 'auto' and job.monitor not in asked
	assert open(job.rule_path).read().splitlines()[1].split('\t')[3] == 'auto'
	assert text.count(f'Path Monitoring {job.monitor} which is on a disk that is not there') == 1
	fake_pool.add_mount(job.monitor)
	rule, = rv.parse_rules(job.rule_path)
	assert rule.mon_fs_signature == 'fake-uuid'


def test_parse_rules_fills_no_monitoring_signature_on_a_pool_missing_a_disk(job, fake_pool, monkeypatch):
	a, _ = fake_pool.add(job.monitor, ['a', 'b'])
	fake_pool.drop(a)
	write_rule(job, mon_fs_signature='auto')
	asked = _asking(monkeypatch)
	rule, = rv.parse_rules(job.rule_path)
	assert rule.mon_fs_signature == 'auto' and job.monitor not in asked


def test_parse_rules_keeps_a_file_monitored_path_auto_and_says_the_job_waits(job, monkeypatch, capsys):
	monitor = os.path.join(job.root, 'a_file')
	open(monitor, 'w').write('x')
	_write_auto_monitor(job, monitor)
	asked = _asking(monkeypatch)
	capsys.readouterr()
	rule, = rv.parse_rules(job.rule_path)
	out = capsys.readouterr()
	assert rule.mon_fs_signature == 'auto' and monitor not in asked
	text = out.out + out.err
	assert 'which is not a folder' in text and 'a folder is there, which the job waits for' in text


def test_parse_rules_vault_file_warning_promises_no_folder_made(job, monkeypatch, capsys):
	vault = os.path.join(job.root, 'a_file')
	open(vault, 'w').write('x')
	row = rule_row(job, vault_fs_signature='auto')
	row[2] = vault
	with open(job.rule_path, 'w') as f:
		f.write('\t'.join(rv.REVERB_RULE_TSV_HEADER) + '\n' + '\t'.join(row) + '\n')
	_asking(monkeypatch)
	capsys.readouterr()
	rv.parse_rules(job.rule_path)
	out = capsys.readouterr()
	text = out.out + out.err
	assert f'Vault Path {vault} which is not a folder' in text and 'a folder is there, which the job waits for' in text
	assert 'has made the folder' not in text


def test_rule_lines_keys_lines_as_tsvz_does():
	content = (b'work\tx\n' b'work\ta\n' b'# work\tb\n' b'#work\tc\n' b'work \td\r\n' b'\x00work\te\x00\n' b' work\tf\n'
		b'#_defaults_#\tg\n' b'#_defaults_#\th\n' b'\tz\n' b'\t \t\r\n' b'gone\ta\n' b'gone\t \t\n' b'kept\n' b'kept\tb')
	assert rv.rule_lines(content) == {'work': [(2, ['work', 'a']), (5, ['work', 'd']), (6, ['work', 'e'])], ' work': [(7, [' work', 'f'])],
		'': [(10, ['', 'z'])], 'gone': [(12, ['gone', 'a']), (13, ['gone', '', ''])], 'kept': [(14, ['kept']), (15, ['kept', 'b'])]}

def test_each_start_warns_once_per_repeated_name_and_changes_nothing(job, capsys):
	# the live file's shape: comment lines, a defaults row, short lines first, the full rows later; and one name whose last
	# line has nothing after it
	stub = lambda name: '\t'.join([name, job.monitor, job.vault])
	full = lambda name: '\t'.join([name] + rule_row(job)[1:])
	_rule_file(job, HEADER_14, '# a comment', '#_defaults_#\t' + '\t' * 10, stub('a'), stub('b'), full('a'), full('b'), full('c'), 'c')
	before = open(job.rule_path, 'rb').read()
	assert [rule.job_name for rule in rv.parse_rules(job.rule_path, read_only=True)] == ['a', 'b']
	assert 'is on lines' not in capsys.readouterr().out
	assert [rule.job_name for rule in rv.parse_rules(job.rule_path)] == ['a', 'b']
	out = capsys.readouterr().out
	assert f'Warning: Job name a is on lines 4, 6 of {job.rule_path}: line 6 is used and the others are ignored.' in out
	assert f'Warning: Job name b is on lines 5, 7 of {job.rule_path}: line 7 is used and the others are ignored.' in out
	assert (f'Warning: Job name c is on lines 8, 9 of {job.rule_path}: line 9 has no cell after the name, so no line is used '
		'and the job does not run.') in out
	assert out.count('is on lines') == 3
	assert open(job.rule_path, 'rb').read() == before

def test_a_job_whose_only_rows_end_empty_is_warned_before_the_empty_file_exit(job, capsys):
	_rule_file(job, HEADER_14, rule_row(job), job.job_name)
	with pytest.raises(SystemExit):
		rv.parse_rules(job.rule_path)
	assert 'line 3 has no cell after the name' in capsys.readouterr().out

def test_parse_rules_keeps_earlier_lines_with_the_same_name(job, monkeypatch):
	_asking(monkeypatch)
	write_rule(job)
	with open(job.rule_path, 'a') as f:
		f.write('\t'.join(rule_row(job, mon_fs_signature='auto')) + '\n')
	before = open(job.rule_path).read().splitlines()
	rv.parse_rules(job.rule_path)
	after = open(job.rule_path).read().splitlines()
	assert after[:2] == before[:2] and len(after) == 3
	assert after[2].split('\t')[3] == 'fake-uuid'

def test_a_repeated_dirty_name_stays_one_job_at_the_next_start(job, monkeypatch):
	_asking(monkeypatch)
	row = rule_row(job, mon_fs_signature='auto')
	row[0] = 'My Job'
	_rule_file(job, HEADER_12, row, row)
	assert [rule.job_name for rule in rv.parse_rules(job.rule_path)] == ['my-job']
	lines = open(job.rule_path).read().splitlines()
	assert [line.split('\t')[0] for line in lines[1:]] == ['My Job', 'My Job'] and lines[2].split('\t')[3] == 'fake-uuid'
	rules = rv.parse_rules(job.rule_path)
	assert [rule.job_name for rule in rules] == ['my-job'] and rv.colliding_job_names(rules) == {}


def test_a_compressed_rule_file_with_a_repeated_name_is_warned(job, capsys):
	import gzip
	stub = '\t'.join([job.job_name, job.monitor, job.vault])
	_rule_file(job, HEADER_14, stub, rule_row(job))
	rule_path = job.rule_path + '.gz'
	with gzip.open(rule_path, 'wb') as f:
		f.write(open(job.rule_path, 'rb').read())
	os.remove(job.rule_path)
	assert [rule.job_name for rule in rv.parse_rules(rule_path)] == [job.job_name]
	assert f'Warning: Job name {job.job_name} is on lines 2, 3 of {rule_path}: line 3 is used and the others are ignored.' in capsys.readouterr().out

def test_a_repeated_dirty_name_leaves_the_rule_file_alone_at_the_second_start(job, monkeypatch):
	_asking(monkeypatch)
	row = rule_row(job, mon_fs_signature='auto')
	row[0] = 'My Job'
	_rule_file(job, HEADER_12, row, row)
	rv.parse_rules(job.rule_path)
	os.utime(job.rule_path, ns=(1_000_000_000, 1_000_000_000))
	before = os.stat(job.rule_path)
	content = open(job.rule_path, 'rb').read()
	rv.parse_rules(job.rule_path)
	after = os.stat(job.rule_path)
	assert (after.st_ino, after.st_mtime_ns) == (before.st_ino, before.st_mtime_ns)
	assert open(job.rule_path, 'rb').read() == content


@pytest.mark.parametrize('read_only', [True, False], ids=['read_only', 'the_daemons'])
@pytest.mark.parametrize('spelt', ['link', 'link/../monitor', 'above/monitor', '//monitor'])
def test_a_path_through_a_link_of_ones_own_stays_in_the_row_and_each_start_follows_it(spelt, read_only, job, monkeypatch, capsys):
	# FAILS on 0.56.5 for the daemon: the first start wrote the folder the link led to into the row, so a link turned later was not followed, and the job went on over the old folder. The signature goes into
	# the row as for any path, as in 0.56.5: with it left auto a start before the path's disk took the signature of the disk below, and the job then stood until a restart. A path with // in front counts as
	# any other (FAILS on 0.56.7 as built: it was taken for one through a link, and its signature left out)
	disks = {}
	monkeypatch.setattr(rv, 'get_fs_signatures', lambda path: [disks.setdefault(path, 'the disk')])
	new = os.path.join(os.path.realpath(job.root), 'larger', 'monitor')
	os.makedirs(new)
	os.symlink(job.monitor, os.path.join(job.root, 'link'))
	os.symlink(job.root, os.path.join(job.root, 'above'))
	written = '/' + job.monitor if spelt == '//monitor' else os.path.join(job.root, spelt)
	write_rule(job._replace(monitor=written), mon_fs_signature='auto', vault_fs_signature='auto')
	rule, = rv.parse_rules(job.rule_path, read_only=read_only)
	old, filled = os.path.realpath(job.monitor), 'auto' if read_only else 'the disk'
	assert (rule.mon_path, rule.mon_fs_signature) == (old, filled) and rule._fields == tuple(rv.REVERB_RULE_HEADER)
	assert (_row(job)[1], _row(job)[3], _row(job)[10]) == (written, filled, filled)
	if spelt == '//monitor':
		return
	# the folder is moved to a larger disk and the link turned: the job goes by the new folder, and on another disk it waits, with the cell's signature, until the cell is set to auto
	for link, target in (('link', new), ('above', os.path.dirname(new))):
		os.unlink(os.path.join(job.root, link))
		os.symlink(target, os.path.join(job.root, link))
	disks[new] = 'a larger disk'
	rule, = rv.parse_rules(job.rule_path, read_only=read_only)
	assert (rule.mon_path, rule.mon_fs_signature, _row(job)[1]) == (new, filled, written)
	if not read_only:
		assert not rv.check_fs_signature(new, rule.mon_fs_signature)
		# the cell set to auto, as the alert's way out
		write_rule(job._replace(monitor=written), mon_fs_signature='auto', vault_fs_signature='auto')
		rule, = rv.parse_rules(job.rule_path)
		assert rule.mon_fs_signature == _row(job)[3] == 'a larger disk' and rv.check_fs_signature(new, rule.mon_fs_signature)
	assert 'Path Monitoring' not in capsys.readouterr().out.replace('Auto filled', '')


@pytest.mark.parametrize('there', [True, False], ids=['there', 'gone'])
def test_a_command_finds_the_job_by_the_link_in_its_row_and_by_the_folder_it_leads_to(there, job):
	# FAILS on 0.56.7 as built: with the folder there the row's own path was under no job, and with it gone (the disk out) the folder's real path was, and the daemon's wait named the link
	real, link = (os.path.join(os.path.realpath(job.root), *names) for names in (('disk1', 'photos'), ('photos',)))
	if there:
		os.makedirs(real)
	os.symlink(real, link)
	write_rule(job._replace(monitor=link))
	for read_only in (True, False):
		rules = rv.parse_rules(job.rule_path, read_only=read_only)
		assert [rule.mon_path for rule in rules] == [real] and _row(job)[1] == link
		for typed in (link, real):
			assert [rv.find_job(rules, path, restoring=True) for path in (typed, f'{typed}/a.txt')] == [(rules[0], ''), (rules[0], 'a.txt')]
	# a link another user can turn is not followed to a job by its own name
	shared = os.path.join(job.root, 'shared')
	os.mkdir(shared)
	os.chmod(shared, 0o777)
	os.symlink(real, os.path.join(shared, 'link'))
	with pytest.raises(rv.CommandError):
		rv.find_job(rules, os.path.join(shared, 'link'))


@pytest.mark.parametrize('spelt', ['monitor', './monitor/', 'link'])
def test_a_relative_path_is_written_from_the_root_with_its_links_as_they_are(spelt, job, monkeypatch, capsys):
	# the next start, or a command, can run in another folder: the row gets the path the job was started with
	os.symlink(job.monitor, os.path.join(job.root, 'link'))
	write_rule(job._replace(monitor=spelt))
	monkeypatch.chdir(job.root)
	root, read = os.getcwd(), rv.parse_rules(job.rule_path)[0].mon_path
	assert (read, _row(job)[1]) == (os.path.realpath(job.monitor), f'{root}/{spelt}')
	assert f'Warning: Rule job has a relative Path Monitoring. Changing to {root}/{spelt}\n' in capsys.readouterr().out
	monkeypatch.chdir('/')
	assert [rule.mon_path for rule in rv.parse_rules(job.rule_path, read_only=True)] == [read]


@pytest.mark.parametrize('spelt, goes_by', [('later', 'later'), ('./later/', 'later'), ('../later', 'monitor/../later'), ('link', 'link')], ids=['plain', 'with_dots_and_slashes', 'with_two_dots', 'through_a_link'])
def test_a_relative_path_that_is_not_there_yet_is_written_from_the_root_too(spelt, goes_by, job, monkeypatch, capsys):
	# FAILS on 0.56.7: the row kept it as it was written, so the next start, in another folder, backed up that one's. The link is one's own, to a folder that is not there: the row gets the link's path, and the job goes by where it leads
	monkeypatch.chdir(job.monitor)
	os.symlink('mounted-later', os.path.join(job.monitor, 'link'))
	write_rule(job._replace(monitor=spelt))
	real = os.getcwd()
	first = rv.parse_rules(job.rule_path)[0].mon_path
	assert (_row(job)[1], first) == (f'{real}/{spelt}', f"{os.path.dirname(real)}/{goes_by}" if '..' in spelt else f"{real}/{'mounted-later' if spelt == 'link' else goes_by}")
	assert f'Warning: Rule job has a relative Path Monitoring. Changing to {real}/{spelt}\n' in capsys.readouterr().out
	monkeypatch.chdir('/')
	for read_only in (False, True):
		assert [rule.mon_path for rule in rv.parse_rules(job.rule_path, read_only=read_only)] == [first]
	assert _row(job)[1] == f'{real}/{spelt}'


@pytest.mark.parametrize('read_only', [True, False], ids=['read_only', 'the_daemons'])
@pytest.mark.parametrize('spelt, goes_by', [('later', 'later'), ('.//later/', 'later'), ('later/.', 'later'), ('not-mounted-yet/../later', 'not-mounted-yet/../later')])
def test_a_path_that_is_not_there_stays_in_the_row_as_it_is_written(spelt, goes_by, read_only, job, monkeypatch):
	# FAILS where it is spelt with `.` or `//`: the job went by that spelling, which no path of its change lists has. Now by the path normalised, but with `..` in it, as links that
	# are not there yet can lie before one; the row keeps its spelling, whatever else the daemon fills in there
	written, top = f'{job.root}/{spelt}', job.root
	_asking(monkeypatch)
	write_rule(job._replace(monitor=written), vault_fs_signature='auto')
	rule, = rv.parse_rules(job.rule_path, read_only=read_only)
	assert rule.mon_path == f'{top}/{goes_by}'
	assert (_row(job)[1], _row(job)[10]) == (written, 'auto' if read_only else 'fake-uuid')


@pytest.mark.parametrize('read_only', [True, False], ids=['read_only', 'the_daemons'])
@pytest.mark.parametrize('spelt', ['link', './/link/.'], ids=['plain', 'with_dots_and_slashes'])
def test_a_path_through_a_link_another_user_can_turn_stays_in_the_row(spelt, read_only, job, capsys, monkeypatch):
	# FAILS for the daemon, which went by the folder the link led to at its start, and for the other spelling: where another user can turn a link on a job's path, the daemon and the
	# commands go by the path in the row, normalised. Each start says where it leads now, and neither that nor the signature read there goes into the row, whatever else is filled in
	monkeypatch.setattr(rv, 'get_fs_signatures', lambda path: ['fake-uuid'])
	shared = os.path.join(job.root, 'shared')
	os.mkdir(shared)
	os.chmod(shared, 0o777)
	link, written = os.path.join(shared, 'link'), os.path.join(shared, spelt)
	os.symlink(job.monitor, link)
	write_rule(job._replace(monitor=written), mon_fs_signature='auto', vault_fs_signature='auto')
	for _ in ('a start', 'the next'):
		rule, = rv.parse_rules(job.rule_path, read_only=read_only)
		assert (rule.mon_path, rule.mon_fs_signature) == (link, 'auto' if read_only else 'fake-uuid')
		said = capsys.readouterr().out
		assert f'Warning: Rule job has Path Monitoring {written}, where {turned_reason(link)}: the job goes by what it leads to, now {os.path.realpath(job.monitor)}\n' in said
		assert 'dirty Path Monitoring' not in said
		row = _row(job)
		assert (row[1], row[3], row[10]) == (written, 'auto', 'auto' if read_only else 'fake-uuid')


def test_a_path_through_a_link_another_user_can_turn_to_a_folder_that_is_not_there_stays_the_rows(job):
	# FAILS where only a folder that is there is kept from the job: it goes by the path in the row, never by where such a link leads
	shared = os.path.join(job.root, 'shared')
	os.mkdir(shared)
	os.chmod(shared, 0o777)
	link = os.path.join(shared, 'link')
	os.symlink(os.path.join(job.root, 'not-there'), link)
	write_rule(job._replace(monitor=link))
	for read_only in (True, False):
		assert [rule.mon_path for rule in rv.parse_rules(job.rule_path, read_only=read_only)] == [link]


@pytest.mark.parametrize('mode', [0o755, 0o777], ids=['ones_own', 'another_users'])
def test_a_path_that_is_a_loop_of_links_is_said_to_be_missing_and_no_more(mode, job, capsys):
	# FAILS without its line: a second warning said that the job goes by what the path leads to, now the path itself
	folder = os.path.join(job.root, 'folder')
	os.mkdir(folder)
	os.chmod(folder, mode)
	loop = os.path.join(folder, 'loop')
	os.symlink(loop, loop)
	write_rule(job._replace(monitor=f'{loop}/.'))
	for read_only in (True, False):
		rule, = rv.parse_rules(job.rule_path, read_only=read_only)
		said = capsys.readouterr().out
		assert rule.mon_path == loop and f'has Path Monitoring: {loop}/. which does not exist, the job will wait for it\n' in said
		assert 'goes by what it leads to' not in said


@pytest.mark.parametrize('name', ['a\tb', 'a\nb', 'a<sep>b', 'a<LF>b', 'a</sep/>b', 'a</LF/>b'],
	ids=['a_tab', 'a_line_end', 'the_readers_tab', 'the_readers_line_end', 'the_readers_mark_for_its_tab', 'the_readers_mark_for_its_line_end'])
def test_a_row_is_written_only_where_the_reader_reads_it_back_as_one(name, job, monkeypatch):
	# a relative path, in a working folder of such a name: the job runs on it, and the row stays as it was written, start after start
	folder = os.path.join(os.path.realpath(job.root), name)
	os.makedirs(os.path.join(folder, 'data'))
	monkeypatch.chdir(folder)
	write_rule(job._replace(monitor='data'))
	before = open(job.rule_path, 'rb').read()
	for _ in ('a start', 'the next'):
		rule, = rv.parse_rules(job.rule_path)
		assert rule.mon_path == f'{folder}/data' and open(job.rule_path, 'rb').read() == before


@pytest.mark.parametrize('signature', ['a\tb', 'a '], ids=['a_tab', 'a_blank_at_the_end'])
def test_a_row_is_written_only_where_the_reader_reads_each_cell_back(signature, job, monkeypatch):
	# the signature of a device whose name holds a tab, or ends in a blank: the job runs on it, and the row stays as it was written, start after start
	monkeypatch.setattr(rv, 'get_fs_signatures', lambda path: [signature])
	write_rule(job, mon_fs_signature='auto')
	before = open(job.rule_path, 'rb').read()
	for _ in ('a start', 'the next'):
		rule, = rv.parse_rules(job.rule_path)
		assert rule.mon_fs_signature == signature and open(job.rule_path, 'rb').read() == before


@pytest.mark.parametrize('read_only', [True, False], ids=['read_only', 'the_daemons'])
@pytest.mark.parametrize('leads_to', ['the_job_vault', 'a_version', 'the_vault_path'])
@pytest.mark.parametrize('spelt', ['monitor', 'monitor/'], ids=['plain', 'with_a_slash'])
def test_a_path_that_is_a_link_into_the_jobs_own_vault_is_as_one_that_is_not_there(spelt, leads_to, read_only, job, capsys, monkeypatch):
	# FAILS on the base: the row took the folder in the vault as the job's path, and the signature read there; with a link to the Vault Path the job was left out. The row keeps both cells
	# whatever else is filled in, and the job goes by the path in the row
	monkeypatch.setattr(rv, 'get_fs_signatures', lambda path: ['fake-uuid'] if path == job.vault else pytest.fail(f'asked behind {path}'))
	folder = {'the_job_vault': job.job_vault, 'a_version': f'{job.job_vault}/V0--x', 'the_vault_path': job.vault}[leads_to]
	os.makedirs(folder, exist_ok=True)
	os.rmdir(job.monitor)
	os.symlink(folder, job.monitor)
	written = os.path.join(job.root, spelt)
	write_rule(job._replace(monitor=written), mon_fs_signature='auto', vault_fs_signature='auto')
	rule, = rv.parse_rules(job.rule_path, read_only=read_only)
	assert (rule.mon_path, rule.mon_fs_signature) == (job.monitor, 'auto')
	row = _row(job)
	assert (row[1], row[3], row[10]) == (written, 'auto', 'auto' if read_only else 'fake-uuid')
	assert f"Warning: Rule job has Path Monitoring: {written} which leads to {os.path.realpath(folder)}, which is, holds or lies in the job's own folder in the vault" in capsys.readouterr().out


@pytest.mark.parametrize('read_only', [True, False], ids=['read_only', 'the_daemons'])
def test_a_row_that_names_a_folder_of_the_jobs_own_vault_says_to_put_the_row_right(read_only, job, capsys):
	# FAILS on the base: no line, and the job backed the version up. A start of 0.56.3 wrote a version's folder into the row as the job's path: there is no link to remove, and the line says to put the row right
	version = os.path.join(os.path.realpath(job.job_vault), 'V0--x')
	os.makedirs(version)
	write_rule(job._replace(monitor=version))
	rows = open(job.rule_path, encoding='utf-8').read()
	rule, = rv.parse_rules(job.rule_path, read_only=read_only)
	assert rule.mon_path == version and open(job.rule_path, encoding='utf-8').read() == rows
	said = capsys.readouterr().out
	assert f'has Path Monitoring: {version} which leads to {version}, which is, holds or lies in' in said and 'or until its row is put right and the daemon started again' in said


@pytest.mark.parametrize('leads_to', ['another_jobs_vault', 'a_folder_beside_the_job_vault'])
def test_a_link_to_another_folder_under_the_vault_path_is_followed_as_before(leads_to, job):
	# pin: a job may back up another job's vault
	folder = os.path.join(os.path.realpath(job.vault), 'other' if leads_to == 'another_jobs_vault' else 'job-notes')
	os.makedirs(folder)
	os.rmdir(job.monitor)
	os.symlink(folder, job.monitor)
	write_rule(job)
	rule, = rv.parse_rules(job.rule_path)
	assert (rule.mon_path, _row(job)[1]) == (folder, job.monitor)


@pytest.mark.parametrize('cell', ['the path it gave', 'another of its cells'])
def test_a_defaults_row_edited_while_a_disk_is_asked_gives_no_row_what_it_gave(cell, job, monkeypatch):
	# FAILS where the relative path of the defaults row, not there yet, is written into the job's row as the old defaults row had it: the job no longer follows the row that was saved
	monkeypatch.chdir(job.root)
	# a job's row that takes its paths from the defaults row
	def write(default, keep='7', row=(job.job_name, '', '', '', '60')):
		_rule_file(job, HEADER_12, ['#_defaults_#', default, job.vault, 'N/A', *[''] * 4, keep, '', 'auto'], list(row))
	write('later')
	def asked(path):
		write('other', row=_row(job, 2)) if cell == 'the path it gave' else write('later', '30', _row(job, 2))
		return ['fake-uuid']
	monkeypatch.setattr(rv, 'get_fs_signatures', asked)
	rv.parse_rules(job.rule_path)
	assert _row(job, 2) == [job.job_name, '', '', '', '60']
	monkeypatch.setattr(rv, 'get_fs_signatures', lambda path: ['fake-uuid'])
	rule, = rv.parse_rules(job.rule_path)
	assert rule.mon_path == os.path.join(job.root, 'other' if cell == 'the path it gave' else 'later')


@pytest.mark.parametrize('cell, link, told', [('/dev/sdb1', False, True), ('/dev/md127', False, True), ('/dev/mapper/data', True, False), ('/dev/vg0/data', True, False), ('/dev/zvol/tank/v', True, False),
	('/dev/disk/by-id/ata-x', True, False), ('/dev/disk/by-uuid/0f0f', False, False)])
def test_a_device_path_is_warned_of_only_where_it_is_the_kernels_own_name(cell, link, told, job, capsys, monkeypatch):
	# FAILS for a link outside /dev/disk/: the line said that the job runs on whatever disk has the name, but a mount records the device that the link leads to, so the job waits (LVM's and md's names; a /dev/mapper name is a link too)
	islink = os.path.islink
	monkeypatch.setattr(os.path, 'islink', lambda path: link if path == cell else islink(path))
	_rule_file(job, HEADER_12, [job.job_name, job.monitor, job.vault, cell, '', 'auto', '', 'none', '', '', 'N/A'])
	rv.parse_rules(job.rule_path)
	assert ('a device path' in capsys.readouterr().out) is told
