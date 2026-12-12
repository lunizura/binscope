import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))
sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "examples"))

import pytest  # noqa: E402
from make_samples import make_elf, make_macho, make_pe, make_save  # noqa: E402


@pytest.fixture
def pe_bytes():
    return make_pe()


@pytest.fixture
def elf_bytes():
    return make_elf()


@pytest.fixture
def macho_bytes():
    return make_macho()


@pytest.fixture
def save_bytes():
    return make_save()
