# Copyright (c) 2026, Xnerv Wang <xnervwang@gmail.com>
# All rights reserved.
# 
# Redistribution and use in source and binary forms, with or without
# modification, are permitted provided that the following conditions are met:
# 
# 1. Redistributions of source code must retain the above copyright notice,
#    this list of conditions and the following disclaimer.
# 2. Redistributions in binary form must reproduce the above copyright
#    notice, this list of conditions and the following disclaimer in the
#    documentation and/or other materials provided with the distribution.
# 
# THIS SOFTWARE IS PROVIDED BY THE COPYRIGHT HOLDERS AND CONTRIBUTORS "AS IS"
# AND ANY EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED TO, THE
# IMPLIED WARRANTIES OF MERCHANTABILITY AND FITNESS FOR A PARTICULAR PURPOSE
# ARE DISCLAIMED. IN NO EVENT SHALL THE COPYRIGHT HOLDER OR CONTRIBUTORS BE
# LIABLE FOR ANY DIRECT, INDIRECT, INCIDENTAL, SPECIAL, EXEMPLARY, OR
# CONSEQUENTIAL DAMAGES (INCLUDING, BUT NOT LIMITED TO, PROCUREMENT OF
# SUBSTITUTE GOODS OR SERVICES; LOSS OF USE, DATA, OR PROFITS; OR BUSINESS
# INTERRUPTION) HOWEVER CAUSED AND ON ANY THEORY OF LIABILITY, WHETHER IN
# CONTRACT, STRICT LIABILITY, OR TORT (INCLUDING NEGLIGENCE OR OTHERWISE)
# ARISING IN ANY WAY OUT OF THE USE OF THIS SOFTWARE, EVEN IF ADVISED OF THE
# POSSIBILITY OF SUCH DAMAGE.

#!/usr/bin/env python3
"""Regression tests for the liteflow-compose tools.

Run with no arguments from anywhere:

    python3 tools/liteflow-compose/tests/run_tests.py

Four groups, each guarding a failure this toolchain has actually shown:

  smoke        every script parses and its --help runs, so a syntax error or a
               missing import cannot reach a commit
  golden       the generators reproduce the checked-in example output byte for
               byte, which is what catches "the examples are wrong" the moment
               it happens
  round-trip   each example diagram parses back into the yaml sitting next to it.
               Compared as loaded objects, not text: the example yaml is written
               by hand, so it carries comments and its own key order
  negative     a broken diagram, and broken yaml, must be REFUSED with the
               expected message - not merely refused

No dependencies beyond what the tools already need: yaml and jsonschema.
"""
import os
import re
import subprocess
import sys
import tempfile

import yaml

HERE = os.path.dirname(os.path.abspath(__file__))
TOOLS = os.path.dirname(HERE)
PY = sys.executable

FIXED_SEED = "424242"       # draw-graphviz picks random colours unless pinned


class Failure(AssertionError):
    pass


def run(script, *args, expect=0):
    """Run one of the tools and return its combined output."""
    r = subprocess.run([PY, os.path.join(TOOLS, script), *map(str, args)],
                       capture_output=True, text=True)
    out = r.stdout + r.stderr
    if expect is not None and r.returncode != expect:
        raise Failure(f"{script} exited {r.returncode}, expected {expect}\n{out}")
    return r.returncode, out


def tool_scripts():
    return sorted(f for f in os.listdir(TOOLS) if f.endswith(".py"))


def same_bytes(a, b):
    with open(a, "rb") as fa, open(b, "rb") as fb:
        return fa.read() == fb.read()


# ---------------------------------------------------------------- smoke

def test_scripts_compile():
    import py_compile
    with tempfile.TemporaryDirectory() as tmp:
        for name in tool_scripts():
            try:
                py_compile.compile(os.path.join(TOOLS, name), doraise=True,
                                   cfile=os.path.join(tmp, name + "c"))
            except py_compile.PyCompileError as exc:
                raise Failure(f"{name} does not parse:\n{exc}")


def test_help_runs():
    for name in tool_scripts():
        run(name, "--help")


# --------------------------------------------------------------- golden

def _example(name):
    return os.path.join(TOOLS, name)


def test_conf_compose_matches_checked_in_output():
    # Only example-regular keeps generated .conf files; example-firewall-rules
    # exists for the firewall generator and its output/ holds only those rules.
    for ex in ("example-regular",):
        d = _example(ex)
        with tempfile.TemporaryDirectory() as tmp:
            run("conf-compose.py", "-n", f"{d}/nodes.yaml",
                "-t", f"{d}/tunnels.yaml", tmp)
            for f in sorted(os.listdir(tmp)):
                want = os.path.join(d, "output", f)
                if not os.path.exists(want):
                    raise Failure(f"{ex}: generated {f} has no counterpart in output/")
                if not same_bytes(os.path.join(tmp, f), want):
                    raise Failure(f"{ex}: {f} differs from the checked-in copy")


def test_firewall_rules_match_checked_in_output():
    d = _example("example-firewall-rules")
    with tempfile.TemporaryDirectory() as tmp:
        run("generate-firewall-rules.py", "-n", f"{d}/nodes.yaml",
            "-t", f"{d}/tunnels.yaml", "-c", f"{d}/clients.yaml", tmp)
        for f in sorted(os.listdir(tmp)):
            want = os.path.join(d, "output", f)
            if not os.path.exists(want):
                raise Failure(f"generated {f} has no counterpart in output/")
            if not same_bytes(os.path.join(tmp, f), want):
                raise Failure(f"{f} differs from the checked-in copy")


def test_graphviz_output_is_reproducible():
    """The colours are random unless the seed is pinned, so the check is that
    pinning it works - the rendered png and svg are never compared, they change
    with the graphviz version."""
    d = _example("example-regular")
    with tempfile.TemporaryDirectory() as tmp:
        outs = []
        for i in (1, 2):
            dot = os.path.join(tmp, f"{i}.dot")
            img = os.path.join(tmp, f"{i}.png")
            run("draw-graphviz.py", "-n", f"{d}/nodes.yaml", "-t", f"{d}/tunnels.yaml",
                "-d", dot, "-i", img, "--color_schema_seed", FIXED_SEED)
            if os.path.getsize(dot) == 0 or os.path.getsize(img) == 0:
                raise Failure("draw-graphviz produced an empty file")
            outs.append(dot)
        if not same_bytes(*outs):
            raise Failure("same --color_schema_seed gave two different .dot files")


# ----------------------------------------------------------- round-trip

def test_example_diagrams_round_trip():
    for ex in ("example-regular", "example-firewall-rules"):
        d = _example(ex)
        diagram = os.path.join(d, "topology.drawio")
        if not os.path.exists(diagram):
            raise Failure(f"{ex}/topology.drawio is missing")
        with tempfile.TemporaryDirectory() as tmp:
            run("drawio-to-yaml.py", "-d", diagram, "--out", tmp)
            for f in ("nodes.yaml", "tunnels.yaml", "clients.yaml"):
                src = os.path.join(d, f)
                if not os.path.exists(src):
                    continue
                got = yaml.safe_load(open(os.path.join(tmp, f)))
                want = yaml.safe_load(open(src))
                if got != want:
                    raise Failure(f"{ex}/{f}: the diagram does not parse back into it\n"
                                  f"  from diagram: {got}\n  in repo:      {want}")


# ------------------------------------------------------------- negative

MINIMAL_NODES = """\
srv:
  service:
    node_id: 1
    listen_endpoint: 0.0.0.0:9901
    max_incoming_peers: 9
    debug_log: 0
  transport:
    password: 1234-5678-90AB-CDEF
  domain: srv.example.com
cli:
  service:
    node_id: 2
    connect_peers:
      - srv
    debug_log: 0
  transport:
    password: 1234-5678-90AB-CDEF
  domain: 127.0.0.1
"""

MINIMAL_TUNNELS = """\
t.one:
  tcp_tunnel_id: 1011
  entrances:
    - node: cli
      listen_endpoint: 0.0.0.0:1010
  forwards:
    - node: srv
      destination_endpoint: 127.0.0.1:8301
"""


def _minimal_diagram(tmp):
    src = os.path.join(tmp, "yaml")
    os.makedirs(src, exist_ok=True)
    open(os.path.join(src, "nodes.yaml"), "w").write(MINIMAL_NODES)
    open(os.path.join(src, "tunnels.yaml"), "w").write(MINIMAL_TUNNELS)
    out = os.path.join(tmp, "min.drawio")
    r = subprocess.run([PY, os.path.join(HERE, "make_example_drawio.py"), src, out],
                       capture_output=True, text=True)
    if r.returncode != 0:
        raise Failure("could not build the minimal fixture:\n" + r.stdout + r.stderr)
    return out


def _drop_attr(text, attr):
    """Remove one attribute from the first edge that has it."""
    m = re.search(r'<mxCell id="pe0"[^>]*>', text)
    edge = m.group(0)
    return text.replace(edge, re.sub(r'\s%s="[^"]*"' % attr, "", edge, count=1), 1)


def _duplicate_edge(text, edge_id):
    """Add a second edge with the same ends, which must be reported, not deduped."""
    block = re.search(r'<mxCell id="%s".*?</mxCell>' % edge_id, text, re.S).group(0)
    return text.replace("</root>", block.replace('id="%s"' % edge_id,
                                                 'id="%s-dup"' % edge_id) + "</root>", 1)


DIAGRAM_CASES = [
    ("an edge end left unattached",
     lambda t: _drop_attr(t, "source"),
     "is not attached to anything"),
    ("an edge pointing at a shape that is not there",
     lambda t: t.replace('source="n2"', 'source="nope"', 1),
     "which is not in the file"),
    ("the same direction drawn twice",
     lambda t: _duplicate_edge(t, "pe0"),
     "is drawn 2 times"),
    ("a misspelled row key",
     lambda t: t.replace('value="debug_log"', 'value="deubg_log"', 1),
     "unknown row key"),
    ("a membership row naming a tunnel that is not defined",
     lambda t: t.replace('value="t.one"', 'value="t.typo"', 1),
     "not in 'tunnel definitions'"),
    ("inline html left in a cell",
     lambda t: t.replace('value="srv.example.com"',
                         'value="&lt;u&gt;srv.example.com&lt;/u&gt;"', 1),
     "inline HTML"),
    ("explicit set to something that is not true or false",
     lambda t: re.sub(r'(<mxCell id="n2-m0-c3"[^>]*?)value=""',
                      r'\1value="yes"', t, count=1),
     "must be true or false"),
]


def test_broken_diagrams_are_refused():
    with tempfile.TemporaryDirectory() as tmp:
        good = _minimal_diagram(tmp)
        rc, out = run("drawio-to-yaml.py", "-d", good, "--check")
        if "0 error(s)" not in out:
            raise Failure("the minimal fixture should be clean:\n" + out)
        base = open(good).read()
        for name, mutate, expected in DIAGRAM_CASES:
            broken = os.path.join(tmp, "broken.drawio")
            text = mutate(base)
            if text == base:
                raise Failure(f"{name}: the mutation changed nothing, "
                              "so the case tests nothing")
            open(broken, "w").write(text)
            rc, out = run("drawio-to-yaml.py", "-d", broken, "--check", expect=None)
            if rc == 0:
                raise Failure(f"{name}: accepted, should have been refused\n{out}")
            if expected not in out:
                raise Failure(f"{name}: refused, but not for the expected reason\n"
                              f"  wanted: {expected}\n{out}")


YAML_CASES = [
    ("tcp and udp id equal on one tunnel",
     {"tunnels": MINIMAL_TUNNELS.replace("tcp_tunnel_id: 1011",
                                         "tcp_tunnel_id: 1011\n  udp_tunnel_id: 1011")},
     "tcp_tunnel_id equals udp_tunnel_id"),
    ("one id reused by two tunnels",
     {"tunnels": MINIMAL_TUNNELS + MINIMAL_TUNNELS.replace("t.one:", "t.two:")},
     "Duplicate"),
    ("a tunnel with no forwards",
     {"tunnels": MINIMAL_TUNNELS.split("  forwards:")[0]},
     "forwards"),
    ("connect_peers naming a node that cannot listen",
     {"nodes": MINIMAL_NODES.replace("      - srv", "      - cli")},
     "cannot be connected to"),
    ("the two ends of a link disagreeing on the password",
     {"nodes": MINIMAL_NODES.replace("1234-5678-90AB-CDEF", "FFFF-FFFF-FFFF-FFFF", 1)},
     "Mismatched transport.password"),
    ("an entrance on a node that does not exist",
     {"tunnels": MINIMAL_TUNNELS.replace("node: cli", "node: ghost", 1)},
     "not found in nodes.yaml"),
]


def test_broken_yaml_is_refused():
    with tempfile.TemporaryDirectory() as tmp:
        for name, over, expected in YAML_CASES:
            d = os.path.join(tmp, re.sub(r"\W+", "_", name))
            os.makedirs(d, exist_ok=True)
            open(os.path.join(d, "nodes.yaml"), "w").write(
                over.get("nodes", MINIMAL_NODES))
            open(os.path.join(d, "tunnels.yaml"), "w").write(
                over.get("tunnels", MINIMAL_TUNNELS))
            rc, out = run("validate-yamls.py", "-n", f"{d}/nodes.yaml",
                          "-t", f"{d}/tunnels.yaml", expect=None)
            if rc == 0:
                raise Failure(f"{name}: accepted, should have been refused\n{out}")
            if expected not in out:
                raise Failure(f"{name}: refused, but not for the expected reason\n"
                              f"  wanted: {expected}\n{out}")


def test_minimal_yaml_is_accepted():
    """Guards the negative cases above: if the baseline were itself invalid they
    would all pass for the wrong reason."""
    with tempfile.TemporaryDirectory() as tmp:
        open(os.path.join(tmp, "nodes.yaml"), "w").write(MINIMAL_NODES)
        open(os.path.join(tmp, "tunnels.yaml"), "w").write(MINIMAL_TUNNELS)
        run("validate-yamls.py", "-n", f"{tmp}/nodes.yaml", "-t", f"{tmp}/tunnels.yaml")


GROUPS = [
    ("smoke", [test_scripts_compile, test_help_runs]),
    ("golden", [test_conf_compose_matches_checked_in_output,
                test_firewall_rules_match_checked_in_output,
                test_graphviz_output_is_reproducible]),
    ("round-trip", [test_example_diagrams_round_trip]),
    ("negative", [test_minimal_yaml_is_accepted,
                  test_broken_diagrams_are_refused,
                  test_broken_yaml_is_refused]),
]


def main():
    passed = failed = 0
    for group, tests in GROUPS:
        print(f"\n== {group} ==")
        for fn in tests:
            name = fn.__name__.replace("test_", "").replace("_", " ")
            try:
                fn()
            except Failure as exc:
                failed += 1
                print(f"  FAIL  {name}\n        " + str(exc).replace("\n", "\n        "))
            except Exception as exc:                      # noqa: BLE001
                failed += 1
                print(f"  ERROR {name}: {type(exc).__name__}: {exc}")
            else:
                passed += 1
                print(f"  ok    {name}")
    print(f"\n{passed} passed, {failed} failed")
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
