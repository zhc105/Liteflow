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
"""Build a .drawio topology out of a yaml set, for examples and test fixtures.

Two uses only:

  * regenerate example-*/topology.drawio after the example yaml changes, so the
    diagram next to a yaml set never drifts from it;
  * build the small fixtures the negative tests mutate.

The layout is a plain grid. That is deliberate - these diagrams document the
format and get parsed by tests, they are not meant to look authored.

DO NOT point this at a hand-tuned topology. A real topology has every edge routed
by hand, and regenerating it throws that away; the recovery path is the editor
history, not this script. Edit the cells of such a file in place instead.

Usage: make_example_drawio.py <yaml_dir> <out.drawio>
"""
import html
import os
import sys

import yaml

SRC, DST = sys.argv[1], sys.argv[2]

KEY_W, VAL_W, EP_W, EXP_W = 165, 235, 130, 60
ROW_W = KEY_W + VAL_W + EP_W + EXP_W
ROW_H, TITLE_H = 26, 30
BLUE, GREEN, HDR = "#dae8fc", "#d5e8d4", "#bac8d3"
BLUE_STROKE, GREEN_STROKE = "#6c8ebf", "#82b366"

SCALAR_ORDER = ("node_id", "domain", "listen_endpoint", "max_incoming_peers",
                "debug_log", "dns_server", "password", "transmit_rate_min",
                "nic_ips", "outbound_ips")


def esc(s):
    return html.escape(str(s), quote=True)


def scalar_rows(node):
    svc = node.get("service", {})
    tr = node.get("transport", {})
    out = []
    for key in SCALAR_ORDER:
        if key in svc:
            out.append((key, svc[key]))
        elif key in tr:
            out.append((key, tr[key]))
        elif key in node:
            v = node[key]
            out.append((key, v if isinstance(v, str) else ", ".join(map(str, v))))
    return out


def table_style(fill, stroke):
    return (f"shape=table;startSize={TITLE_H};container=1;collapsible=0;"
            "childLayout=tableLayout;fixedRows=1;rowLines=0;columnLines=0;"
            "fontStyle=1;align=center;html=1;whiteSpace=wrap;"
            f"fillColor={fill};strokeColor={stroke};")


ROW_STYLE = ("shape=tableRow;horizontal=0;startSize=0;swimlaneHead=0;swimlaneBody=0;"
             "strokeColor=inherit;top=0;left=0;bottom=0;right=0;collapsible=0;"
             "dropTarget=0;fillColor=none;points=[[0,0.5],[1,0.5]];"
             "portConstraint=eastwest;")


def cell_style(fill, top, right, bold):
    s = ("shape=partialRectangle;html=1;whiteSpace=wrap;connectable=0;"
         f"strokeColor=inherit;overflow=hidden;fillColor={fill};top={top};left=0;"
         f"bottom=0;right={right};pointerEvents=1;align=left;spacingLeft=6;")
    return s + "fontStyle=1;" if bold else s


class Out:
    def __init__(self):
        self.parts = []

    def cell(self, cid, parent, style, value, geo, extra=""):
        self.parts.append(
            f'        <mxCell id="{cid}" parent="{parent}" style="{style}" '
            f'value="{esc(value)}" vertex="1"{extra}>\n'
            f'          <mxGeometry {geo} as="geometry">\n'
            f'            <mxRectangle {geo.split(" x=")[0]} as="alternateBounds" />\n'
            f'          </mxGeometry>\n'
            f'        </mxCell>\n')

    def plain(self, cid, parent, style, value, geo):
        self.parts.append(
            f'        <mxCell id="{cid}" parent="{parent}" style="{style}" '
            f'value="{esc(value)}" vertex="1">\n'
            f'          <mxGeometry {geo} as="geometry"/>\n'
            f'        </mxCell>\n')

    def edge(self, cid, src, dst, style):
        self.parts.append(
            f'        <mxCell id="{cid}" parent="1" style="{style}" '
            f'edge="1" source="{src}" target="{dst}">\n'
            f'          <mxGeometry relative="1" as="geometry"/>\n'
            f'        </mxCell>\n')


nodes = yaml.safe_load(open(os.path.join(SRC, "nodes.yaml")))
tunnels = yaml.safe_load(open(os.path.join(SRC, "tunnels.yaml")))
cpath = os.path.join(SRC, "clients.yaml")
clients = yaml.safe_load(open(cpath)) if os.path.exists(cpath) else {}

# membership rows per node, derived from the tunnels
members = {n: [] for n in nodes}
for tname, t in tunnels.items():
    for e in t.get("entrances", []):
        members[e["node"]].append(("entrance", tname, e["listen_endpoint"],
                                   e.get("explicit")))
    for f in t.get("forwards", []):
        members[f["node"]].append(("forward", tname, f["destination_endpoint"],
                                   f.get("explicit")))

out = Out()
ids = {}
COL_X, ROW_Y, GAP_X, GAP_Y = 40, 40, 200, 80
per_row = 2
y_cursor = [ROW_Y, ROW_Y]

for i, (name, node) in enumerate(nodes.items()):
    col = i % per_row
    x = COL_X + col * (ROW_W + GAP_X)
    y = y_cursor[col]
    scalars = scalar_rows(node)
    mem = members[name]
    n_rows = len(scalars) + (1 + len(mem) if mem else 0)
    height = TITLE_H + n_rows * ROW_H
    listener = "listen_endpoint" in node.get("service", {})
    tid = "n%d" % node["service"]["node_id"]
    ids[name] = tid
    out.plain(tid, "1", table_style(GREEN if listener else BLUE,
                                   GREEN_STROKE if listener else BLUE_STROKE),
              name, f'height="{height}" width="{ROW_W}" x="{x}" y="{y}"')

    ry = 0
    for j, (key, val) in enumerate(scalars):
        rid = f"{tid}-r{j}"
        out.plain(rid, tid, ROW_STYLE, "",
                  f'height="{ROW_H}" width="{ROW_W}" y="{ry}"')
        out.cell(f"{rid}-k", rid, cell_style("none", 1 if j else 0, 1, True),
                 key, f'height="{ROW_H}" width="{KEY_W}"')
        out.cell(f"{rid}-v", rid, cell_style("none", 1 if j else 0, 0, False),
                 val, f'height="{ROW_H}" width="{VAL_W}" x="{KEY_W}"')
        out.cell(f"{rid}-e", rid, cell_style("none", 1 if j else 0, 0, False),
                 "", f'height="{ROW_H}" width="{EP_W}" x="{KEY_W + VAL_W}"')
        out.cell(f"{rid}-x", rid, cell_style("none", 1 if j else 0, 0, False),
                 "", f'height="{ROW_H}" width="{EXP_W}" x="{KEY_W + VAL_W + EP_W}"')
        ry += ROW_H

    if mem:
        hid = f"{tid}-hdr"
        out.plain(hid, tid, ROW_STYLE, "",
                  f'height="{ROW_H}" width="{ROW_W}" y="{ry}"')
        for k, (label, w) in enumerate(zip(("role", "tunnel", "endpoint", "explicit"),
                                           (KEY_W, VAL_W, EP_W, EXP_W))):
            xoff = sum((KEY_W, VAL_W, EP_W, EXP_W)[:k])
            out.cell(f"{hid}-c{k}", hid,
                     cell_style(HDR, 1, 0 if k == 3 else 1, True), label,
                     f'height="{ROW_H}" width="{w}"'
                     + (f' x="{xoff}"' if k else ""))
        ry += ROW_H

        mem.sort(key=lambda m: (m[0] != "entrance", m[1]))
        for j, (role, tname, endpoint, explicit) in enumerate(mem):
            rid = f"{tid}-m{j}"
            fill = BLUE if role == "entrance" else GREEN
            out.plain(rid, tid, ROW_STYLE, "",
                      f'height="{ROW_H}" width="{ROW_W}" y="{ry}"')
            for k, (val, w, bold) in enumerate((
                    (role, KEY_W, True), (tname, VAL_W, False),
                    (endpoint, EP_W, False),
                    ("" if explicit is None else str(explicit).lower(), EXP_W, False))):
                xoff = sum((KEY_W, VAL_W, EP_W, EXP_W)[:k])
                out.cell(f"{rid}-c{k}", rid,
                         cell_style(fill, 1, 0 if k == 3 else 1, bold), val,
                         f'height="{ROW_H}" width="{w}"'
                         + (f' x="{xoff}"' if k else ""))
            ry += ROW_H

    y_cursor[col] = y + height + GAP_Y

# definitions tables, below the node grid
base_y = max(y_cursor) + 40
td_w = 300 + 70 + 70 + 140
out.plain("tundef", "1", table_style(BLUE, BLUE_STROKE), "tunnel definitions",
          f'height="{TITLE_H + (len(tunnels) + 1) * ROW_H}" width="{td_w}" '
          f'x="{COL_X}" y="{base_y}"')
rows = [("tunnel", "tcp_id", "udp_id", "clients")]
for tname, t in tunnels.items():
    cli = t.get("clients")
    rows.append((tname, t.get("tcp_tunnel_id", ""), t.get("udp_tunnel_id", ""),
                 cli if isinstance(cli, str) else
                 ", ".join(cli) if cli else ""))
for j, vals in enumerate(rows):
    rid = f"tundef-r{j}"
    out.plain(rid, "tundef", ROW_STYLE, "",
              f'height="{ROW_H}" width="{td_w}" y="{j * ROW_H}"')
    for k, (val, w) in enumerate(zip(vals, (300, 70, 70, 140))):
        xoff = sum((300, 70, 70, 140)[:k])
        out.cell(f"{rid}-c{k}", rid,
                 cell_style(HDR if j == 0 else "none", 1 if j else 0,
                            0 if k == 3 else 1, j == 0 or k == 0),
                 val, f'height="{ROW_H}" width="{w}"'
                      + (f' x="{xoff}"' if k else ""))

if clients:
    cd_w = 200 + 360
    out.plain("clidef", "1", table_style(BLUE, BLUE_STROKE), "client groups",
              f'height="{TITLE_H + (len(clients) + 1) * ROW_H}" width="{cd_w}" '
              f'x="{COL_X + td_w + GAP_X}" y="{base_y}"')
    crows = [("client group", "CIDRs")]
    for g, v in clients.items():
        crows.append((g, v if isinstance(v, str) else ", ".join(v)))
    for j, (a, b) in enumerate(crows):
        rid = f"clidef-r{j}"
        out.plain(rid, "clidef", ROW_STYLE, "",
                  f'height="{ROW_H}" width="{cd_w}" y="{j * ROW_H}"')
        out.cell(f"{rid}-c0", rid,
                 cell_style(HDR if j == 0 else "none", 1 if j else 0, 1, True),
                 a, f'height="{ROW_H}" width="200"')
        out.cell(f"{rid}-c1", rid,
                 cell_style(HDR if j == 0 else "none", 1 if j else 0, 0, j == 0),
                 b, f'height="{ROW_H}" width="360" x="200"')

# one edge per connect_peers entry: dialer -> peer
n = 0
for name, node in nodes.items():
    for peer in node.get("service", {}).get("connect_peers", []) or []:
        style = ("edgeStyle=orthogonalEdgeStyle;rounded=0;html=1;"
                 "exitX=1;exitY=0.5;exitDx=0;exitDy=0;"
                 "entryX=0;entryY=0.5;entryDx=0;entryDy=0;"
                 "startArrow=none;endArrow=classic;")
        out.edge(f"pe{n}", ids[name], ids[peer], style)
        n += 1

xml = ('<mxfile host="liteflow-compose">\n'
       '  <diagram name="Nodes" id="pgNodes">\n'
       '    <mxGraphModel dx="1500" dy="1200" grid="1" gridSize="10" guides="1" '
       'tooltips="1" connect="1" arrows="1" fold="1" page="1" pageScale="1" '
       'pageWidth="1600" pageHeight="1200" math="0" shadow="0">\n'
       '      <root>\n'
       '        <mxCell id="0"/>\n'
       '        <mxCell id="1" parent="0"/>\n'
       + "".join(out.parts) +
       '      </root>\n'
       '    </mxGraphModel>\n'
       '  </diagram>\n'
       '</mxfile>\n')
open(DST, "w", encoding="utf-8").write(xml)
print(f"nodes {len(nodes)}, tunnels {len(tunnels)}, client groups {len(clients)}, "
      f"edges {n}")
print("written:", DST)
