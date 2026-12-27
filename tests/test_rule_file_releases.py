'''
A rule file as people have it, read by this release as 0.56.5 read it, and by 0.56.5 again once this release has written into it: a release gone back to finds the jobs it had.
'''
import importlib.util
import os
import subprocess
import sys

import pytest
import reverberator as rv
from tests.conftest import syncfs_stand_in
from tests.harness import rule_row

pytestmark = pytest.mark.unit

HEADER = rv.REVERB_RULE_TSV_HEADER


@pytest.fixture(scope='module')
def release_0565(tmp_path_factory):
	'''reverberator.py as 0.56.5 has it, out of the repository.'''
	path = tmp_path_factory.mktemp('release') / 'reverberator_0565.py'
	with open(path, 'wb') as f:
		if subprocess.run(['git', 'show', 'f258d9c:reverberator.py'], stdout=f, stderr=subprocess.DEVNULL, cwd=os.path.dirname(rv.__file__)).returncode:
			pytest.skip('a copy of the repository without the commit of 0.56.5')
	spec = importlib.util.spec_from_file_location('reverberator_0565', path)
	module = importlib.util.module_from_spec(spec)
	sys.modules[spec.name] = module
	spec.loader.exec_module(module)
	# a test never syncs the filesystem under the basetemp
	module.LIBC_SYNCFS = syncfs_stand_in
	assert module.__version__ == '0.56.5' and hasattr(module, 'upgrade_rule_file_header')
	yield module
	del sys.modules[spec.name]


@pytest.fixture
def both(job, release_0565, monkeypatch, capsys):
	'''both(text): the rules each release reads out of a rule file of text, each from a copy of its own, and what stands in this release's once it has written into it. The disks' signatures are stood in for.'''
	for module in (rv, release_0565):
		monkeypatch.setattr(module, 'get_fs_signatures', lambda path: [f'disk-of-{os.path.basename(path)}'])
	def read(module, text):
		with open(job.rule_path, 'w', newline='') as f:
			f.write(text)
		rules = [tuple(rule) for rule in module.parse_rules(job.rule_path)]
		capsys.readouterr()
		with open(job.rule_path, newline='') as f:
			return rules, f.read()
	def both(text):
		ours, written = read(rv, text)
		theirs, _ = read(release_0565, text)
		# gone back to, and forward again over what that release writes in its turn
		back, theirs_written = read(release_0565, written)
		again, _ = read(rv, theirs_written)
		return ours, theirs, back, again, written
	return both


def _text(header, *rows, newline='\n'):
	return newline.join('\t'.join(row) for row in (header, *rows)) + newline


# {column: the words a cell of it can hold, beside a plain value}. Not here: none in Backup Size Limit and a duration in an interval, which this release reads otherwise, on purpose
WORDS = {3: ['', 'auto', 'AUTO', 'N/A', '4b1c'], 4: ['', 'auto', 'none', '90'], 5: ['', 'auto', 'none', '3600'], 6: ['', 'auto', 'none', 'False'], 7: ['', 'auto', 'none', 'False'], 8: ['', 'auto', 'none', '7'],
	9: ['', 'auto', '0', '5%,i5%', '500G'], 10: ['', 'auto', 'N/A', '4b1c'], 11: ['', 'none', 'skip.txt'], 12: ['', '1d', 'off']}
DEFAULTS = {'none': [], 'the_samples': [['#_defaults_#', '', '/var/reverbs/', 'auto', '60', '86400', 'True', 'True', '0', '5%,i5%', 'auto', '']], 'of_all': [['#_defaults_#', '', '/var/reverbs/', 'N/A', '5', '900', 'False', 'False', '3', '9%', 'N/A', 'shared.txt', '2d']]}


@pytest.mark.parametrize('defaults', DEFAULTS)
@pytest.mark.parametrize('columns', [11, 12, 13, 15])
def test_each_cell_is_read_as_before_and_again_by_the_release_gone_back_to(columns, defaults, job, both):
	plain = rule_row(job) + ['', '', '']
	for column, words in WORDS.items():
		for word in words if column < columns else ():
			row = [*plain[:column], word, *plain[column + 1:]][:columns]
			ours, theirs, back, again, written = both(_text(HEADER[:columns], *DEFAULTS[defaults], row))
			assert ours == theirs == back == again and len(ours) == 1, (column, word)
			assert [len(line.split('\t')) for line in written.splitlines()] == [columns, *map(len, DEFAULTS[defaults]), columns], (column, word)


@pytest.mark.parametrize('newline', ['\n', '\r\n'])
def test_a_file_with_all_that_people_have_in_it_is_read_as_before(newline, job, both, monkeypatch):
	monkeypatch.chdir(job.root)
	for name in ('linked', 'relative', 'vaults'):
		os.makedirs(os.path.join(job.root, name), exist_ok=True)
	os.symlink('linked', os.path.join(job.root, 'link'))
	old_header = [*HEADER[:7], 'Only Sync Attributes (permissions) ', *HEADER[8:11]]
	of = lambda name, *cells: [name, *cells]
	row = rule_row(job)
	ours, theirs, back, again, written = both(_text(old_header, ['# The name for the Job', *['d'] * 10], ['# need to be unique', *['e'] * 10], DEFAULTS['the_samples'][0][:11], [''],
		of('short', job.monitor, job.vault), of('defaulted', job.monitor), of('twice', *row[1:]), of('Dirty Name!', *row[1:11]), of('twice', *row[1:3], 'auto'), of('through', f'{job.root}/link', job.vault, 'auto'),
		of('relative', 'relative', job.vault, 'auto'), of('dots', f'{job.root}/link/../relative/', job.vault, 'auto'), of('gone', f'{job.root}/gone', job.vault, 'auto'), of('long', *row[1:], '1d', '20', '4', 'a note'), newline=newline))
	assert ours == theirs == back == again
	assert [rule[0] for rule in ours] == ['short', 'defaulted', 'twice', 'dirty-name', 'through', 'relative', 'dots', 'gone', 'long']
	lines = [line.split('\t') for line in written.split(newline)[:-1]]
	assert lines[0] == old_header and [len(line) for line in lines] == [11, 11, 11, 11, 1, 11, 4, 12, 11, 11, 11, 11, 11, 11, 16]
	assert '\r' not in written.replace('\r\n', '')
