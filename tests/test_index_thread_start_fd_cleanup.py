"""Regression: a reader thread launch failure must not leak its Git stdout pipe."""
from __future__ import annotations

from unittest import mock

import pytest

from codeguard.core import CodeGuardError
from codeguard.scanners import index_blobs


def test_thread_start_failure_closes_unread_stdout():
    process = mock.Mock()
    process.pid = 12345
    process.stdout = mock.Mock()
    process.wait.return_value = 0
    process.poll.return_value = None

    with (
        mock.patch.object(index_blobs.subprocess, "Popen", return_value=process),
        mock.patch.object(index_blobs.threading.Thread, "start", side_effect=RuntimeError("secret local path")),
        mock.patch.object(index_blobs.os, "killpg", create=True),
    ):
        with pytest.raises(CodeGuardError, match="Unable to enumerate local Git-index objects") as error:
            index_blobs._read_index_output("/unused")

    assert "secret local path" not in str(error.value)
    process.stdout.close.assert_called_once_with()
    process.wait.assert_called_once()
