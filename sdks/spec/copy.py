# Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

"""Copies the shared rule file into every library and into the Kestiro program.

    python sdks/spec/copy.py

Each library reads its own copy, so that one folder is all an app needs. The
tests of every library compare the copy with this file.
"""

import os
import shutil
import subprocess

HERE = os.path.dirname(os.path.abspath(__file__))
COPIES = [
    "../go/rules.json",
    "../node/src/rules.json",
    "../python/kestiro_protect/rules.json",
    "../ruby/lib/kestiro/protect/rules.json",
    "../java/src/main/resources/io/kestiro/protect/rules.json",
    "../dotnet/src/Kestiro.Protect/rules.json",
    "../../cli/pkg/shield/apprules.json",
]

for c in COPIES:
    to = os.path.normpath(os.path.join(HERE, c))
    os.makedirs(os.path.dirname(to), exist_ok=True)
    shutil.copyfile(os.path.join(HERE, "rules.json"), to)
    print(to)

# PHP keeps the rules as PHP code, so that its opcode cache holds them.
php = shutil.which("php")
if php:
    subprocess.run([php, os.path.join(HERE, "../php/tools/rules.php"), os.path.join(HERE, "rules.json"), os.path.join(HERE, "../php/src/ruledata.php")], check=True)
    print("sdks/php/src/ruledata.php")
else:
    print("PHP is not installed here: run  php sdks/php/tools/rules.php sdks/spec/rules.json sdks/php/src/ruledata.php")
