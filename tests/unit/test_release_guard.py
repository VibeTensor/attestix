"""Exercise release gates without registry writes or real credentials."""
import json
import hashlib
import io
from pathlib import Path
from unittest.mock import patch
import urllib.error

import pytest
import tomllib

import release_guard as guard


ROOT = Path(__file__).resolve().parents[2]
# The release under test is whatever pyproject.toml says, so a version bump
# does not break the gate tests.
VERSION = tomllib.loads((ROOT / 'pyproject.toml').read_text(encoding='utf-8'))['project']['version']
TAG = 'v' + VERSION


def test_current_source_metadata_agrees():
    assert guard.project_metadata(ROOT, TAG)['requires-python'] == '>=3.11'


@pytest.mark.parametrize('tag', ['v0.4.3', '0.6.1', 'v0.6.1rc1', 'v0.6.1; echo bad'])
def test_wrong_release_selector_is_rejected(tag):
    with pytest.raises(guard.ReleaseError):
        guard.project_metadata(ROOT, tag)


def test_malformed_mcp_package_is_rejected(tmp_path):
    (tmp_path / 'attestix').mkdir()
    for name in ['pyproject.toml', 'attestix/__init__.py']:
        (tmp_path / name).write_bytes((ROOT / name).read_bytes())
    manifest = json.loads((ROOT / 'server.json').read_text())
    manifest['packages'] = ['invalid']
    (tmp_path / 'server.json').write_text(json.dumps(manifest))
    with pytest.raises(guard.ReleaseError, match='MCP package'):
        guard.project_metadata(tmp_path, TAG)


def test_existing_version_cannot_be_silently_skipped():
    with patch.object(guard, 'registry_metadata', return_value={'info': {}}):
        with pytest.raises(guard.ReleaseError, match='already exists'):
            guard.require_unpublished('0.6.1')


def test_registry_outage_is_not_an_available_version():
    failure = urllib.error.HTTPError('https://pypi.org', 503, 'Unavailable', {}, None)
    with patch.object(guard.urllib.request, 'urlopen', side_effect=failure):
        with pytest.raises(guard.ReleaseError, match='503'):
            guard.require_unpublished('0.6.1')


@pytest.mark.parametrize('name', ['../escape', '/absolute', 'x/credentials.json', 'x/.env.production', 'x/SECURE_VAULT/a', 'x/private.key'])
def test_sensitive_or_escaping_archive_names_are_rejected(name):
    with pytest.raises(guard.ReleaseError):
        guard.safe_members([name])


def test_stale_distribution_directory_is_rejected(tmp_path):
    (tmp_path / 'attestix-0.4.3.tar.gz').touch()
    with pytest.raises(guard.ReleaseError, match='exactly'):
        guard.artifact_metadata(tmp_path, {'version': '0.6.1'})


def test_published_file_hash_must_match_reviewed_artifact():
    project = guard.project_metadata(ROOT, TAG)
    published = {'info': {'version': VERSION, 'requires_python': '>=3.11',
                         'description': 'mcp-name: io.github.VibeTensor/attestix'},
                 'urls': [{'filename': 'attestix.whl', 'digests': {'sha256': 'wrong'}, 'yanked': False,
                           'url': 'https://files.pythonhosted.org/attestix.whl'}]}
    with patch.object(guard, 'registry_metadata', return_value=published):
        with pytest.raises(guard.ReleaseError, match='digests'):
            guard.require_published(project, {'attestix.whl': 'reviewed'})


def published_fixture():
    return {'info': {'version': VERSION, 'requires_python': '>=3.11',
                     'description': 'mcp-name: io.github.VibeTensor/attestix'},
            'urls': [{'filename': 'attestix.whl', 'digests': {'sha256': hashlib.sha256(b'reviewed').hexdigest()},
                      'yanked': False, 'url': 'https://files.pythonhosted.org/attestix.whl'}]}


@pytest.mark.parametrize('url', ['http://evil.example/x.whl', 'https://files.pythonhosted.org.evil.example/x.whl',
                                 'https://:password@files.pythonhosted.org/x.whl'])
def test_unexpected_artifact_origin_is_rejected_without_download(url):
    published = published_fixture()
    published['urls'][0]['url'] = url
    expected = {'attestix.whl': published['urls'][0]['digests']['sha256']}
    with patch.object(guard, 'registry_metadata', return_value=published), patch.object(guard.urllib.request, 'urlopen') as download:
        with pytest.raises(guard.ReleaseError, match='origin'):
            guard.wait_for_published(guard.project_metadata(ROOT, TAG), expected)
        download.assert_not_called()


def test_downloaded_bytes_must_match_registry_and_reviewed_digest():
    published = published_fixture()
    expected = {'attestix.whl': published['urls'][0]['digests']['sha256']}
    with patch.object(guard, 'registry_metadata', return_value=published), patch.object(guard.urllib.request, 'urlopen', return_value=io.BytesIO(b'different')):
        with pytest.raises(guard.PublishedPending, match='Downloaded'):
            guard.require_published(guard.project_metadata(ROOT, TAG), expected)


@pytest.mark.parametrize('marker,accepted', [('mcp-name: io.github.VibeTensor/attestix', True),
                                          ('<!-- mcp-name: io.github.VibeTensor/attestix -->', True),
                                          ('mcp-name: io.github.VibeTensor/attestix-other', False)])
def test_marker_boundaries_agree_before_and_after_publication(marker, accepted):
    assert bool(guard.MCP_MARKER_BYTES.search(marker.encode())) == accepted
    assert bool(guard.MCP_MARKER_TEXT.search(marker)) == accepted


def test_complete_published_verification_retries_then_recovers():
    pending = [guard.PublishedPending('missing'), guard.PublishedPending('empty urls'),
               guard.PublishedPending('stale metadata'), guard.PublishedPending('digest mismatch')]
    with patch.object(guard, 'require_published', side_effect=[*pending, {'verified': 'digest'}]) as verify, patch.object(guard.time, 'sleep') as sleep:
        assert guard.wait_for_published({}) == {'verified': 'digest'}
        assert verify.call_count == 5
        assert [call.args[0] for call in sleep.call_args_list] == [2, 4, 8, 16]


def test_retry_exhaustion_does_not_sleep_after_final_attempt():
    with patch.object(guard, 'require_published', side_effect=guard.PublishedPending('stale')), patch.object(guard.time, 'sleep') as sleep:
        with pytest.raises(guard.PublishedPending):
            guard.wait_for_published({}, attempts=2)
        sleep.assert_called_once_with(2)


def test_permanent_policy_failure_is_never_retried():
    with patch.object(guard, 'require_published', side_effect=guard.ReleaseError('yanked')) as verify, patch.object(guard.time, 'sleep') as sleep:
        with pytest.raises(guard.ReleaseError, match='yanked'):
            guard.wait_for_published({})
        verify.assert_called_once()
        sleep.assert_not_called()


def _changelog_root(tmp_path, heading, extra=''):
    (tmp_path / 'docs').mkdir()
    for name in ['CHANGELOG.md', 'docs/changelog.md']:
        (tmp_path / name).write_text(f'# Changelog\n\n{heading}\n\n- a change\n{extra}', encoding='utf-8')
    return tmp_path


def test_dated_changelog_is_accepted(tmp_path):
    guard.require_dated_changelog(_changelog_root(tmp_path, '## [0.6.1] - 2026-12-29'), '0.6.1')


@pytest.mark.parametrize('heading', ['## [0.6.1] - Unreleased', '## [0.6.1] - ' + 'RELEASE' + '_DATE',
                                     '## [0.6.0] - 2026-12-29', '## [0.6.1] - 29 Dec 2026'])
def test_undated_changelog_is_refused(tmp_path, heading):
    with pytest.raises(guard.ReleaseError, match='changelog'):
        guard.require_dated_changelog(_changelog_root(tmp_path, heading), '0.6.1')


def test_release_date_token_anywhere_is_refused(tmp_path):
    root = _changelog_root(tmp_path, '## [0.6.1] - 2026-12-29', extra='### attestix-core 0.1.2 - ' + 'RELEASE' + '_DATE\n')
    with pytest.raises(guard.ReleaseError, match='placeholder'):
        guard.require_dated_changelog(root, '0.6.1')


def test_compiled_files_are_not_scanned(tmp_path):
    # The guard's own bytecode holds the folded constant; it is not shipped source.
    root = _changelog_root(tmp_path, '## [0.6.1] - 2026-12-29')
    (root / '__pycache__').mkdir()
    (root / '__pycache__' / 'release_guard.cpython-311.pyc').write_bytes(('RELEASE' + '_DATE').encode())
    (root / 'tool.pyc').write_bytes(('RELEASE' + '_DATE').encode())
    guard.require_dated_changelog(root, '0.6.1')


def test_cache_directories_are_not_scanned(tmp_path):
    root = _changelog_root(tmp_path, '## [0.6.1] - 2026-12-29')
    (root / '.pytest_cache' / 'v').mkdir(parents=True)
    (root / '.pytest_cache' / 'v' / 'nodeids').write_text('RELEASE' + '_DATE', encoding='utf-8')
    guard.require_dated_changelog(root, '0.6.1')


def test_real_checkout_passes():
    # The last released version (0.6.1) keeps its dated heading. Until the
    # release PR dates it (release day, step 0), the VERSION heading carries the
    # release-date token, which the guard refuses; once dated, the whole guard
    # passes for VERSION.
    text = (ROOT / 'CHANGELOG.md').read_text(encoding='utf-8')
    assert '## [0.6.1] - 2026-12-29' in text
    if guard.PLACEHOLDER in text:
        assert f'## [{VERSION}] - {guard.PLACEHOLDER}' in text
        with pytest.raises(guard.ReleaseError, match='not dated|placeholder'):
            guard.require_dated_changelog(ROOT, VERSION)
    else:
        guard.require_dated_changelog(ROOT, VERSION)


def _locks(tmp_path, pin):
    for name in guard.CORE_LOCKS:
        (tmp_path / name).parent.mkdir(parents=True, exist_ok=True)
        (tmp_path / name).write_text(f'x==1 \\\n    --hash=sha256:{"0" * 64}\nattestix-core=={pin} \\\n'
                                     f'    --hash=sha256:{"1" * 64}\n', encoding='utf-8')
    return tmp_path


@pytest.mark.parametrize('pin', ['0.2.0', '0.2.7'])
def test_lock_pinning_a_core_in_range_is_accepted(tmp_path, pin):
    guard.require_locked_core(_locks(tmp_path, pin), {'dependencies': ['attestix-core>=0.2.0,<0.3.0']})


@pytest.mark.parametrize('pin', ['0.1.1', '0.3.0'])
def test_lock_pinning_a_core_out_of_range_is_refused(tmp_path, pin):
    with pytest.raises(guard.ReleaseError, match='outside'):
        guard.require_locked_core(_locks(tmp_path, pin), {'dependencies': ['attestix-core>=0.2.0,<0.3.0']})


def test_missing_core_pin_or_requirement_is_refused(tmp_path):
    root = _locks(tmp_path, '0.2.0')
    with pytest.raises(guard.ReleaseError, match='one attestix-core requirement'):
        guard.require_locked_core(root, {'dependencies': ['click>=8']})
    (root / guard.CORE_LOCKS[0]).write_text('x==1\n', encoding='utf-8')
    with pytest.raises(guard.ReleaseError, match='one attestix-core pin'):
        guard.require_locked_core(root, {'dependencies': ['attestix-core>=0.2.0,<0.3.0']})


def test_real_locks_pin_the_core_this_release_needs():
    guard.require_locked_core(ROOT, tomllib.loads((ROOT / 'pyproject.toml').read_text(encoding='utf-8'))['project'])
