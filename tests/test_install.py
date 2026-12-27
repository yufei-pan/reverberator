import importlib.util
import os
import shutil
import subprocess
import sys
import zipfile

import pytest
import reverberator as rv

pytestmark = pytest.mark.process


def test_the_wheel_holds_the_program_and_installs_one_that_runs(tmp_path):
	'''
	What `pip install .` of the checkout does, in its two halves, run in a copy of it with each of its top folders. FAILS on 0.56.5: setuptools, told of no module, takes the folder firewatcher for the one package and leaves
	reverberator.py out, so the install succeeded and the program said ModuleNotFoundError. Skipped where pip cannot fetch setuptools, which it builds with.
	'''
	if importlib.util.find_spec('pip') is None:
		pytest.skip('needs pip')
	checkout, source, env = os.path.dirname(os.path.abspath(rv.__file__)), tmp_path / 'source', {**os.environ, 'PIP_DISABLE_PIP_VERSION_CHECK': '1', 'PIP_CACHE_DIR': str(tmp_path / 'cache')}
	source.mkdir()
	for entry in os.scandir(checkout):
		if entry.name.startswith('.'):
			continue
		if entry.is_dir():
			# a folder counts for a package by its name alone, whatever it holds
			shutil.copytree(entry.path, source / entry.name, ignore=lambda folder, names: names if folder != entry.path else [name for name in names if os.path.isdir(os.path.join(folder, name))])
		else:
			shutil.copy(entry.path, source / entry.name)
	built = subprocess.run([sys.executable, '-m', 'pip', 'wheel', '--no-deps', '-w', str(tmp_path / 'wheels'), str(source)], env=env, capture_output=True, text=True, timeout=300)
	if built.returncode and 'setuptools' in built.stdout + built.stderr and 'No matching distribution' in built.stdout + built.stderr:
		pytest.skip('pip cannot fetch setuptools here')
	assert built.returncode == 0, built.stdout + built.stderr
	wheel, = (tmp_path / 'wheels').iterdir()
	assert [name for name in zipfile.ZipFile(wheel).namelist() if '.dist-info/' not in name] == ['reverberator.py']
	installed = tmp_path / 'installed'
	subprocess.run([sys.executable, '-m', 'pip', 'install', '--no-deps', '--no-index', '--target', str(installed), str(wheel)], env=env, capture_output=True, check=True, timeout=300)
	# the libraries are this run's own; the program is the installed one, as the working folder and the path hold no other
	libraries = [path for path in sys.path if path and os.path.abspath(path) != checkout]
	ran = subprocess.run([sys.executable, str(installed / 'bin' / 'reverberator'), '--version'], env={**env, 'PYTHONPATH': os.pathsep.join([str(installed), *libraries])}, cwd=tmp_path, capture_output=True, text=True, timeout=60)
	assert ran.returncode == 0 and ran.stdout.startswith(f'reverberator {rv.__version__} with '), ran.stdout + ran.stderr
