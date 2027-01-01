#!/usr/bin/env python3
"""Compile the actual diagnostics app with real EDK2 headers and host mocks.

SPDX-License-Identifier: BSD-2-Clause-Patent
"""

import os
from pathlib import Path
import subprocess
import tempfile


def main():
    test_dir = Path(__file__).resolve().parent
    repo_dir = test_dir.parent.parent
    include_dir = repo_dir / "Mu_Basecore/MdePkg/Include"
    with tempfile.TemporaryDirectory(prefix="cupid-diagnostics-test-") as temporary:
        binary = Path(temporary) / "test-cupid-diagnostics"
        subprocess.run(
            [
                os.environ.get("CC", "clang"),
                "-std=c11", "-fshort-wchar", "-Wall", "-Wextra", "-Werror",
                "-fsanitize=address,undefined", "-fno-omit-frame-pointer", "-g",
                f"-I{include_dir}", f"-I{include_dir / 'X64'}",
                str(test_dir / "test_cupid_diagnostics.c"), "-o", str(binary),
            ],
            check=True,
        )
        subprocess.run([str(binary)], check=True)


if __name__ == "__main__":
    main()
