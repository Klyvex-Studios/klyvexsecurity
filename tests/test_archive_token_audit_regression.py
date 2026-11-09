"""Regression coverage for archive filenames containing common separators."""
from codeguard.scanners.git_paths import _archive_backup_candidate


def test_whitespace_and_brackets_are_token_boundaries():
    assert _archive_backup_candidate("db backup.zip")
    assert _archive_backup_candidate("backup (1).zip")
    assert _archive_backup_candidate("db[backup].tar.gz")


def test_non_cue_words_remain_excluded():
    assert not _archive_backup_candidate("backupplan.zip")
    assert not _archive_backup_candidate("exporter.zip")
    assert not _archive_backup_candidate("sample backup.zip")
