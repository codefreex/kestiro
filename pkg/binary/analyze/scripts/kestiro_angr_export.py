# Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.
# Writes every function of a program and the functions it calls as JSON,
# using angr's fast control-flow graph. Usage: python -I this.py <program> <output.json>
import json
import sys

import angr


def main():
    program, output = sys.argv[1], sys.argv[2]
    proj = angr.Project(program, auto_load_libs=False)
    cfg = proj.analyses.CFGFast(normalize=True)
    functions = []
    for addr, func in cfg.kb.functions.items():
        calls = set()
        for site in func.get_call_sites():
            target = func.get_call_target(site)
            if target is None:
                continue
            callee = cfg.kb.functions.function(addr=target)
            if callee is not None and callee.name:
                calls.add(callee.name)
        functions.append({
            "name": func.name,
            "entry": hex(addr),
            "external": bool(func.is_simprocedure or func.is_plt or func.is_syscall),
            "calls": sorted(calls),
        })
    with open(output, "w", encoding="utf-8") as fh:
        json.dump({"tool": "angr", "tool_version": angr.__version__, "functions": functions}, fh)


if __name__ == "__main__":
    main()
