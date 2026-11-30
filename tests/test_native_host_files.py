"""Native scope-file change detection tolerates only access-time changes."""
from types import SimpleNamespace

import pytest

from syn.native_host.service import _same_file


@pytest.mark.parametrize("field", ["st_dev", "st_ino", "st_mode", "st_uid", "st_gid",
    "st_nlink", "st_size", "st_mtime_ns", "st_ctime_ns", "st_atime_ns"])
def test_witness_read_still_detects_replacement_and_content_changes(field):
    original = dict(st_dev=1, st_ino=2, st_mode=0o100644, st_uid=0, st_gid=0,
        st_nlink=1, st_size=256, st_mtime_ns=10, st_ctime_ns=11, st_atime_ns=12)
    observed = {**original, field: original[field] + 1}
    assert _same_file(SimpleNamespace(**original), SimpleNamespace(**observed)) is (field == "st_atime_ns")
