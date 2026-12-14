"""Kontrak perilaku: fase dependen tanpa prasyarat dilewati, --fase kosong
ditolak, dan pola kunci sk- tidak menangkap kata biasa seperti "task-"/"disk-"."""

import re
import types

import pytest

from config import SECRET_PATTERNS


def test_fase_dependen_dibuang_bila_prasyarat_tidak_ada():
    from core import runner
    waves, dropped = runner._get_waves(["js", "dns"], available={"js", "dns"})
    assert dropped == ["js"] and waves == [["dns"]]
    # prasyarat selesai di run sebelumnya (--resume) -> boleh jalan
    waves, dropped = runner._get_waves(["js"], available={"js", "urls"})
    assert dropped == [] and waves == [["js"]]


def test_fase_kosong_setelah_diparse_adalah_error():
    import recon
    with pytest.raises(SystemExit) as exc:
        recon._pick_fases(types.SimpleNamespace(fase=",", A=False))
    assert exc.value.code == 1


@pytest.mark.parametrize("token,expected", [
    ("sk-proj-1a2B3c4D5e6F7g8H9i0J1k2L3m4N5o6P7q8R9s0T1u2V3w4X", True),
    ("sk-ant-api03-AbCdEfGhIjKlMnOpQrStUvWxYz0123456789", True),
    ("task-management-dashboard-component-wrapper", False),
    ("disk-usage-monitor-background-service-worker", False),
])
def test_pola_kunci_sk(token, expected):
    hit = any(re.search(p, token, re.IGNORECASE) for p in SECRET_PATTERNS)
    assert hit is expected
