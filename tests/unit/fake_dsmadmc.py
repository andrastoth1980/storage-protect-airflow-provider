# Copyright 2026 storage-protect-airflow-provider contributors
# SPDX-License-Identifier: Apache-2.0
"""Synthetic stand-in for ``dsmadmc``; ``fake_dsmadmc.json`` next to it selects its behavior.

It exits with code 99 if the caller breaks a safety rule.
"""

from __future__ import annotations

import json
import os
import stat
import subprocess
import sys
import time


def violation(text: str) -> None:
    sys.stderr.write(f"FAKE VIOLATION: {text}\n")
    sys.exit(99)


args = sys.argv[1:]
if any(arg.lower().startswith("-pa") for arg in args):
    violation("password argument")
path = next(arg.split("=", 1)[1] for arg in args if arg.startswith("-credentialsfile="))
if stat.S_IMODE(os.stat(path).st_mode) != 0o600:
    violation("credentials file mode")
if stat.S_IMODE(os.stat(os.path.dirname(path)).st_mode) != 0o700:
    violation("credentials directory mode")
if sys.stdin.read() != "":
    violation("stdin is not empty")

with open(os.path.join(os.path.dirname(__file__), "fake_dsmadmc.json")) as file:
    config = json.load(file)

with open(path, "rb") as credentials, open(config["log"], "w") as log:
    names = ("HOME", "LC_ALL", "LANG", "DSM_DIR", "DSM_CONFIG", "DSM_LOG")
    json.dump(
        {
            "pid": os.getpid(),
            "args": args,
            "path": path,
            "credentials": credentials.read().decode(),
            "env": {name: os.environ.get(name) for name in names},
            "env_names": sorted(os.environ),
        },
        log,
    )

case = config["case"]
out, err = sys.stdout, sys.stderr
if case == "rows":
    out.write("APP01   \tDOM_A\nAPP02\t\n")
elif case == "many":
    for number in range(500):
        out.write(f"N{number}\t{number}\n")
    out.write("\nANS8002I Highest return code was 0.\n")
elif case == "blank":
    out.write("x\n" * 10 + "\n" * 45 + "y\n" * 30)
elif case == "nullonly":
    out.write("\n")
elif case == "nullfirst":
    out.write("\nA\nB\n")
elif case == "nulllast":
    out.write("A\nB\n\n")
elif case == "bannerlast":
    out.write("A\nIBM Storage Protect\n")
elif case == "manynullfirst":
    out.write("\n" + "x\n" * 200)
elif case == "manynulllast":
    out.write("x\n" * 200 + "\n")
elif case == "manynulls":
    out.write("\n" * 200)
elif case == "blanktail":
    out.write("A\tB\n" + "\n" * 50)
elif case == "blanklateauth":
    out.write("\n" + "x\n" * 200 + "ANS1051I Invalid user ID or password\n")
    sys.exit(137)
elif case == "blankauth":
    out.write("\nANS1051I Invalid user ID or password\n")
    sys.exit(137)
elif case == "actlog":
    out.write("2026-12-24 10:00:00\tANR0985I Process 5 ended\n")
    out.write("2026-12-24 10:00:01\tANR0986I Process 6 ended\n")
elif case == "nomatch":
    out.write("ANR2034E SELECT: No match found using this criteria.\nANS8001I Return code 11.\n")
    sys.exit(11)
elif case == "silent11":
    sys.exit(11)
elif case == "auth":
    out.write("ANS1051I Invalid user ID or password\n")
    sys.exit(137)
elif case == "latefail":
    for number in range(500):
        out.write(f"N{number}\t{number}\n")
    out.write("ANR9999D Synthetic failure.\nANS8001I Return code 4.\n")
    sys.exit(4)
elif case == "latenomatch":
    for number in range(500):
        out.write(f"N{number}\t{number}\n")
    out.write("ANR2034E SELECT: No match found using this criteria.\n")
    sys.exit(11)
elif case == "latewidth":
    for number in range(500):
        out.write(f"N{number}\t{number}\n")
    out.write("only one cell\n")
elif case == "hang":
    time.sleep(60)
elif case == "hangchild":
    subprocess.Popen([sys.executable, "-c", "import time; time.sleep(60)"])
    time.sleep(60)
elif case == "escapedchild":
    # The child leaves the process group but keeps the pipes open.
    subprocess.Popen([sys.executable, "-c", "import time; time.sleep(8)"], start_new_session=True)
    time.sleep(60)
elif case == "leftchild":
    null = subprocess.DEVNULL
    child = subprocess.Popen(
        [sys.executable, "-c", "import time; time.sleep(60)"], stdout=null, stderr=null
    )
    out.write(f"{child.pid}\tx\n")
elif case == "earlyauth":
    out.write("ANS1592E Synthetic TLS failure.\n" + "detail\n" * 60)
    sys.exit(8)
elif case == "trickle":
    while True:
        out.write("N\t1\n")
        out.flush()
        time.sleep(0.01)
elif case == "stderrflood":
    err.write("noise without a code\n" * 200_000)
    out.write("APP01\tDOM_A\n")
elif case == "latin1":
    out.buffer.write(b"\xc1RV\xcdZ\tx\n")
elif case == "csv":
    out.write('a,b\tsay "hi"\n\u00e1rv\u00edz\t\n')
elif case == "formulas":
    out.write("=1+1\t-5\n+x\t@y\nA=1\t5\n")
elif case == "longline":
    out.write("A\tB\n" + "x" * 300_000 + "\ty\n")
else:
    violation(f"unknown case {case}")
