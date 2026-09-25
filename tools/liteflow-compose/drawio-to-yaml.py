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
"""Read the liteflow topology .drawio and turn it into the three YAML mappings.

The diagram is the authored source: node tables carry one `key | value` row per
scalar setting plus one `entrance|forward | tunnel | endpoint` row per tunnel the
node takes part in, the tunnel definitions table carries the per-tunnel ids and
client groups, the client groups table carries the CIDR lists, and every edge is
one `connect_peers` entry pointing from the dialer to the peer.

Validation is deliberately split in two:

  * checks about the drawing itself - an edge endpoint that is not attached, a
    row missing a cell, a misspelled row key - live here, because YAML has no
    equivalent concept;
  * every rule about the data is NOT reimplemented. The parsed mappings are
    handed to validate-yamls.py, so the diagram and the YAML are checked by one
    single rule set and cannot drift apart.

Endpoints may be attached to a table, a row or a cell: dragging them onto a row
is deliberate, it keeps lines from overlapping, so an endpoint is resolved up the
parent chain to the node table that owns it.

Usage:
  drawio-to-yaml.py -d <topology.drawio> [--out <dir>]
  drawio-to-yaml.py -d <topology.drawio> --check      # validate only
"""
import argparse
import html
import importlib.util
import os
import re
import sys
import xml.etree.ElementTree as ET
from collections import defaultdict

DEFS_TUNNELS = "tunnel definitions"
DEFS_CLIENTS = "client groups"

# Where each node-table row key belongs in the YAML mapping, and how to read it.
SERVICE_INT = ("node_id", "max_incoming_peers", "debug_log", "prefer_ipv6", "udp_timeout")
SERVICE_STR = ("listen_endpoint", "dns_server")
TRANSPORT_INT = ("transmit_rate_min",)
TRANSPORT_STR = ("password",)
TOPLEVEL_STR = ("domain",)
TOPLEVEL_LIST = ("nic_ips", "outbound_ips")
ROW_KEYS = set(SERVICE_INT + SERVICE_STR + TRANSPORT_INT + TRANSPORT_STR
               + TOPLEVEL_STR + TOPLEVEL_LIST)
ROLES = ("entrance", "forward")
# First cell of the row that labels the columns of the entrance/forward block.
HEADER_KEY = "role"


class Report:
    """Collects every problem instead of stopping at the first one."""

    def __init__(self):
        self.errors = []
        self.notes = []

    def error(self, where, msg):
        self.errors.append((where, msg))

    def note(self, where, msg):
        self.notes.append((where, msg))

    def ok(self):
        return not self.errors

    def dump(self):
        for where, msg in self.notes:
            print(f"note  [{where}] {msg}")
        for where, msg in self.errors:
            print(f"ERROR [{where}] {msg}")
        print(f"\n{len(self.errors)} error(s), {len(self.notes)} note(s)")


class Diagram:
    def __init__(self, path, report):
        self.rep = report
        self.root = ET.parse(path).getroot()
        self.el = {}
        for e in self.root.iter():
            if e.tag in ("mxCell", "object") and e.get("id"):
                self.el[e.get("id")] = e

    # --- raw accessors -------------------------------------------------
    @staticmethod
    def _inner(e):
        return e if e.tag == "mxCell" else e.find("mxCell")

    def style(self, cid):
        c = self._inner(self.el[cid])
        return (c.get("style") or "") if c is not None else ""

    def raw_value(self, cid):
        e = self.el[cid]
        return (e.get("label") if e.tag == "object" else e.get("value")) or ""

    def text(self, cid):
        return html.unescape(re.sub(r"<[^>]+>", " ", self.raw_value(cid))).strip()

    def parent(self, cid):
        c = self._inner(self.el[cid])
        return c.get("parent") if c is not None else None

    def geom(self, cid):
        c = self._inner(self.el[cid])
        return c.find("mxGeometry") if c is not None else None

    def rect(self, cid):
        g = self.geom(cid)
        if g is None:
            return None
        f = lambda k: float(g.get(k) or 0)
        return f("x"), f("y"), f("width"), f("height")

    def kind(self, cid):
        s = self.style(cid)
        c = self._inner(self.el[cid])
        if c is not None and c.get("edge") == "1":
            return "edge"
        # tableRow must be tested first: its style contains "shape=table"
        if "shape=tableRow" in s:
            return "row"
        if "shape=table" in s:
            return "table"
        if "shape=partialRectangle" in s:
            return "cell"
        return "other"

    def children(self, cid):
        return [c for c in self.el if self.parent(c) == cid]

    def rows(self, tid):
        rs = [c for c in self.children(tid) if self.kind(c) == "row"]
        return sorted(rs, key=lambda r: float((self.geom(r).get("y") or 0)))

    def cells(self, rid):
        cs = [c for c in self.children(rid) if self.kind(c) == "cell"]
        return sorted(cs, key=lambda c: float((self.geom(c).get("x") or 0)))

    def tables(self):
        return [c for c in self.el if self.kind(c) == "table" and self.text(c)]

    def node_tables(self):
        return [t for t in self.tables()
                if self.text(t) not in (DEFS_TUNNELS, DEFS_CLIENTS)]

    def owning_table(self, cid):
        """Walk up the parent chain until a table is reached."""
        seen, cur = set(), cid
        while cur in self.el and cur not in seen:
            seen.add(cur)
            if self.kind(cur) == "table":
                return cur
            cur = self.parent(cur)
        return None


def split_list(text):
    return [p.strip() for p in text.split(",") if p.strip()]


def as_int(rep, where, key, text):
    try:
        return int(text)
    except ValueError:
        rep.error(where, f"{key!r} must be an integer, got {text!r}")
        return None


# --- drawing-level checks ---------------------------------------------

def check_drawing(d):
    """Problems that only a drawing can have. Returns the peer pairs it found."""
    rep = d.rep

    titles = defaultdict(list)
    for t in d.tables():
        titles[d.text(t)].append(t)
    for name, ids in titles.items():
        if len(ids) > 1:
            rep.error("tables", f"{len(ids)} tables are titled {name!r}: {ids}")

    for t in d.tables():
        counts = {len(d.cells(r)) for r in d.rows(t)}
        if len(counts) > 1:
            rep.error(d.text(t),
                      f"rows do not all have the same number of cells: {sorted(counts)}"
                      " - drawio resizes a column by index across every row, so the"
                      " column dividers break")

    for t in d.tables():
        for r in d.rows(t):
            for c in d.cells(r):
                if re.search(r"&lt;|<[a-zA-Z/]", d.raw_value(c)):
                    rep.error(f"{d.text(t)}/{r}",
                              f"cell value carries inline HTML, which corrupts the"
                              f" text: {d.raw_value(c)!r}")

    node_rect = {t: d.rect(t) for t in d.node_tables()}

    def containing(px, py):
        return [d.text(t) for t, r in node_rect.items()
                if r and r[0] <= px <= r[0] + r[2] and r[1] <= py <= r[1] + r[3]]

    pairs = defaultdict(list)
    for eid in [c for c in d.el if d.kind(c) == "edge"]:
        cell = d._inner(d.el[eid])
        style = d.style(eid)
        g = d.geom(eid)
        loose = {}
        if g is not None:
            for p in g.findall("mxPoint"):
                if p.get("as") in ("sourcePoint", "targetPoint"):
                    loose[p.get("as")] = (float(p.get("x") or 0), float(p.get("y") or 0))

        ends = {}
        for side, pt in (("source", "sourcePoint"), ("target", "targetPoint")):
            ref = cell.get(side)
            if ref is None:
                hint = ""
                if pt in loose:
                    hit = containing(*loose[pt])
                    hint = (f", the stored point sits inside {hit[0]!r}"
                            if hit else ", the stored point is not inside any node")
                rep.error(f"edge {eid}",
                          f"its {side} end is not attached to anything{hint}")
                ends[side] = None
                continue
            if ref not in d.el:
                rep.error(f"edge {eid}",
                          f"its {side} end names {ref!r}, which is not in the file")
                ends[side] = None
                continue
            owner = d.owning_table(ref)
            if owner is None or owner not in node_rect:
                what = d.text(owner) if owner else "nothing"
                rep.error(f"edge {eid}",
                          f"its {side} end resolves to {what!r}, which is not a node")
                ends[side] = None
                continue
            ends[side] = d.text(owner)

        if not ends.get("source") or not ends.get("target"):
            continue
        if ends["source"] == ends["target"]:
            rep.error(f"edge {eid}", f"both ends land on {ends['source']!r}")
            continue

        start = re.search(r"startArrow=([^;]+)", style)
        end = re.search(r"endArrow=([^;]+)", style)
        has_start = bool(start) and start.group(1) != "none"
        has_end = bool(end) and end.group(1) != "none"
        if not has_start and not has_end:
            rep.error(f"edge {eid}",
                      "neither end has an arrow, so the dial direction is unknown")
            continue
        if has_end:
            pairs[(ends["source"], ends["target"])].append(eid)
        if has_start:
            pairs[(ends["target"], ends["source"])].append(eid)

    for (a, b), ids in pairs.items():
        if len(ids) > 1:
            rep.error("edges", f"{a!r} -> {b!r} is drawn {len(ids)} times: {ids}"
                               " - remove the duplicate instead of leaving both")
    return pairs


# --- building the mappings --------------------------------------------

def build(d, pairs):
    rep = d.rep
    tunnels_defs, clients = {}, {}

    defs = [t for t in d.tables() if d.text(t) == DEFS_TUNNELS]
    if not defs:
        rep.error("diagram", f"no table titled {DEFS_TUNNELS!r}")
    else:
        for r in d.rows(defs[0]):
            v = [d.text(c) for c in d.cells(r)]
            if len(v) < 4:
                rep.error(f"{DEFS_TUNNELS}/{r}",
                          f"row has {len(v)} cells, expected 4")
                continue
            name, tcp, udp, cli = v[0], v[1], v[2], v[3]
            if not name or name == "tunnel":
                continue                      # header row
            if name in tunnels_defs:
                rep.error(DEFS_TUNNELS, f"tunnel {name!r} is defined twice")
                continue
            entry = {}
            if tcp:
                n = as_int(rep, f"{DEFS_TUNNELS}/{name}", "tcp_tunnel_id", tcp)
                if n is not None:
                    entry["tcp_tunnel_id"] = n
            if udp:
                n = as_int(rep, f"{DEFS_TUNNELS}/{name}", "udp_tunnel_id", udp)
                if n is not None:
                    entry["udp_tunnel_id"] = n
            if cli:
                entry["clients"] = "any" if cli.lower() == "any" else split_list(cli)
            entry["entrances"], entry["forwards"] = [], []
            tunnels_defs[name] = entry

    cdefs = [t for t in d.tables() if d.text(t) == DEFS_CLIENTS]
    if cdefs:
        for r in d.rows(cdefs[0]):
            v = [d.text(c) for c in d.cells(r)]
            if len(v) < 2 or not v[0] or v[0] == "client group":
                continue
            clients[v[0]] = "any" if v[1].lower() == "any" else split_list(v[1])

    # Edges carry no order, so connect_peers is sorted by the peer's node_id -
    # the order the topology was authored in, and stable across runs.
    node_ids = {}
    for t in d.node_tables():
        for r in d.rows(t):
            v = [d.text(c) for c in d.cells(r)]
            if v and v[0] == "node_id" and len(v) > 1 and v[1].isdigit():
                node_ids[d.text(t)] = int(v[1])

    nodes = {}
    for t in d.node_tables():
        name = d.text(t)
        service, transport, top = {}, {}, {}
        for r in d.rows(t):
            cells = d.cells(r)
            v = [d.text(c) for c in cells]
            key = v[0] if v else ""
            val = v[1] if len(v) > 1 else ""
            where = f"{name}/{r}"

            if key in ROLES:
                if not val:
                    rep.error(where, f"{key} row names no tunnel")
                    continue
                if val not in tunnels_defs:
                    rep.error(where, f"{key} row names tunnel {val!r}, which is not in"
                                     f" {DEFS_TUNNELS!r}")
                    continue
                endpoint = v[2] if len(v) > 2 else ""
                if not endpoint:
                    rep.error(where, f"{key} row for {val!r} has no endpoint")
                    continue
                entry = {"node": name}
                entry["listen_endpoint" if key == "entrance"
                      else "destination_endpoint"] = endpoint
                # The fourth cell is this entry's explicit setting. Blank means
                # "use the default conf-compose derives from the topology", so the
                # key is left out of the yaml rather than written with the default.
                explicit = v[3] if len(v) > 3 else ""
                if explicit:
                    if explicit.lower() not in ("true", "false"):
                        rep.error(where, f"explicit must be true or false,"
                                         f" got {explicit!r}")
                    else:
                        entry["explicit"] = explicit.lower() == "true"
                tunnels_defs[val]["entrances" if key == "entrance"
                                  else "forwards"].append(entry)
                continue

            if not key or key == HEADER_KEY:
                continue                      # blank row, or the column header
            if key not in ROW_KEYS:
                rep.error(where, f"unknown row key {key!r}; allowed: "
                                 + ", ".join(sorted(ROW_KEYS)))
                continue
            if not val:
                rep.note(where, f"{key!r} has an empty value, treated as not set")
                continue

            if key in SERVICE_INT:
                n = as_int(rep, where, key, val)
                if n is not None:
                    service[key] = n
            elif key in SERVICE_STR:
                service[key] = val
            elif key in TRANSPORT_INT:
                n = as_int(rep, where, key, val)
                if n is not None:
                    transport[key] = n
            elif key in TRANSPORT_STR:
                transport[key] = val
            elif key in TOPLEVEL_STR:
                top[key] = val
            elif key in TOPLEVEL_LIST:
                top[key] = "any" if val.lower() == "any" else split_list(val)

        peers = sorted((b for (a, b) in pairs if a == name),
                       key=lambda p: (node_ids.get(p, 1 << 30), p))
        if peers:
            service["connect_peers"] = peers

        entry = {}
        ordered = ("node_id", "connect_peers", "listen_endpoint",
                   "max_incoming_peers", "debug_log", "dns_server",
                   "prefer_ipv6", "udp_timeout")
        entry["service"] = {k: service[k] for k in ordered if k in service}
        entry["transport"] = {k: transport[k] for k in ("password", "transmit_rate_min")
                              if k in transport}
        for k in ("domain", "nic_ips", "outbound_ips"):
            if k in top:
                entry[k] = top[k]
        nodes[name] = entry

    for name, t in tunnels_defs.items():
        if not t["entrances"] and not t["forwards"]:
            rep.error(DEFS_TUNNELS,
                      f"tunnel {name!r} is defined but no node claims it as an"
                      " entrance or a forward, so it would produce nothing")

    tunnels = {}
    for name, t in tunnels_defs.items():
        out = {}
        for k in ("tcp_tunnel_id", "udp_tunnel_id"):
            if k in t:
                out[k] = t[k]
        for k in ("entrances", "forwards"):
            if t[k]:
                out[k] = t[k]
        if "clients" in t:
            out["clients"] = t["clients"]
        tunnels[name] = out

    return nodes, tunnels, clients


# --- reuse the yaml validator ----------------------------------------

def load_validator(tools_dir):
    """validate-yamls.py cannot be imported by name because of the hyphen."""
    path = os.path.join(tools_dir, "validate-yamls.py")
    spec = importlib.util.spec_from_file_location("validate_yamls", path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def run_yaml_rules(v, tools_dir, nodes, tunnels, clients, rep):
    import json
    ok = True
    for data, schema_name, label in (
            (nodes, "schema-nodes.json", "nodes"),
            (tunnels, "schema-tunnels.json", "tunnels"),
            (clients, "schema-clients.json", "clients")):
        with open(os.path.join(tools_dir, schema_name)) as fh:
            schema = json.load(fh)
        if not v.validate_basic_schema_of_yaml(data, schema, f"<diagram>/{label}"):
            ok = False
    if not ok:
        rep.error("schema", "structural validation failed, see the messages above;"
                            " the cross-reference rules are skipped because they"
                            " index into data whose shape is not guaranteed")
        return
    for fn, args, label in ((v.validate_nodes_yaml, (nodes,), "nodes"),
                            (v.validate_tunnels_yaml, (tunnels, nodes, clients), "tunnels"),
                            (v.validate_clients_yaml, (clients,), "clients")):
        msg = fn(*args)
        if msg:
            rep.error(f"{label} rules", msg)


def main():
    ap = argparse.ArgumentParser(description=__doc__,
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("-d", "--diagram", required=True)
    ap.add_argument("--tools-dir", default=os.path.dirname(os.path.abspath(__file__)),
                    help="where validate-yamls.py and the schemas live")
    ap.add_argument("--check", action="store_true",
                    help="validate only, write nothing")
    ap.add_argument("--out", help="directory to write the three yaml files into")
    args = ap.parse_args()

    rep = Report()
    d = Diagram(args.diagram, rep)
    pairs = check_drawing(d)
    nodes, tunnels, clients = build(d, pairs)

    print(f"parsed: {len(nodes)} nodes, {len(tunnels)} tunnels, "
          f"{len(clients)} client groups, {len(pairs)} peer links\n")

    v = load_validator(args.tools_dir)
    run_yaml_rules(v, args.tools_dir, nodes, tunnels, clients, rep)

    print()
    rep.dump()

    if not rep.ok():
        return 1
    if args.check or not args.out:
        print("\nvalidation only, nothing written")
        return 0

    import yaml
    os.makedirs(args.out, exist_ok=True)
    for data, fname in ((nodes, "nodes.yaml"), (tunnels, "tunnels.yaml"),
                        (clients, "clients.yaml")):
        with open(os.path.join(args.out, fname), "w") as fh:
            yaml.safe_dump(data, fh, default_flow_style=False, sort_keys=False,
                           allow_unicode=True)
        print(f"wrote {os.path.join(args.out, fname)}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
