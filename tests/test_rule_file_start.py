import json
import os
import signal
import sys

import pytest
import reverberator as rv
from tests.harness import write_rule, rule_row, create_job

pytestmark = pytest.mark.unit


@pytest.fixture
def start(tmp_path, monkeypatch):
	'''
	start(rule_path): a start of the daemon on rule_path, with stand-ins for the two threads of a job, which end it once each job has started. Gives {job name: (the arguments its watcher got, those its
	backuper got)}. The state folder is the test's.
	'''
	def run(rule_path, jobs = 1, extra = ()):
		monkeypatch.setattr(sys, 'argv', ['reverberator.py', '--no_log', '-ld', str(tmp_path / 'logs'), *extra, *([rule_path] if rule_path else [])])
		monkeypatch.setenv('REVERB_POLL_WAIT_SECONDS', '0.05')
		monkeypatch.setenv('REVERB_STATE_DIR', str(tmp_path / 'state'))
		# what run_daemon() sets and leaves set
		for name in ('tl', 'BACKUP_SEMAPHORE', 'COMPARE_THREADS', 'POLL_WAIT_SECONDS', 'JOB_RETRY_FIRST_SECONDS', 'JOB_RETRY_MAX_SECONDS', 'DISK_WAIT_GRACE_SECONDS', 'DEBUG', 'STATUS_BOARD', 'POOL_BRANCHES'):
			monkeypatch.setattr(rv, name, getattr(rv, name))
		started = {}
		def stand_in(which):
			def thread(*args, **kwargs):
				job = args[-1] if which else args[-2]
				started.setdefault(job.job_name, {})[which] = args
				if sum(len(found) for found in started.values()) == 2 * jobs:
					rv.GREEN_LIGHT.clear()
				while rv.GREEN_LIGHT.is_set() and job.should_run():
					rv.time.sleep(0.01)
			return thread
		monkeypatch.setattr(rv, 'watcher', stand_in(0))
		monkeypatch.setattr(rv, 'backuper', stand_in(1))
		handlers = {sig: signal.getsignal(sig) for sig in (signal.SIGINT, signal.SIGTERM)}
		try:
			rv.run_daemon()
		finally:
			for sig, handler in handlers.items():
				signal.signal(sig, handler)
			rv.GREEN_LIGHT.set()
		return {name: (found[0], found[1]) for name, found in started.items()}
	return run


def test_the_intervals_reach_the_watcher_in_seconds(job, start):
	# FAILS on 0.56.5: both cells gave their defaults, 60 s and a day, each with an ERROR line
	write_rule(job, min_snapshot='1h', max_snapshot='12h')
	watcher, _ = start(job.rule_path)[job.job_name]
	assert watcher[6:8] == (3600, 43200)
