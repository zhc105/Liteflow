# Copyright (c) 2025-2026, Xnerv Wang <xnervwang@gmail.com>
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

import os
import sys
import json
import yaml
import argparse
import jsonschema
from collections import defaultdict

# Load JSON Schema
def load_json_schema(file_path):
    """Load a JSON schema file."""
    with open(file_path, "r") as schema_file:
        return json.load(schema_file)

# Load YAML file
def load_yaml(file_path):
    """Load a YAML file and return its top-level mapping."""
    try:
        with open(file_path, "r") as yaml_file:
            data = yaml.safe_load(yaml_file)
        if data is None:
            print(f"❌ Error: '{file_path}' is empty.", file=sys.stderr)
            sys.exit(1)
        if not isinstance(data, dict):
            print(f"❌ Error: '{file_path}' must contain a mapping at the top level.",
                  file=sys.stderr)
            sys.exit(1)
        return data
    except FileNotFoundError:
        print(f"❌ Error: The file '{file_path}' was not found.", file=sys.stderr)
    except PermissionError:
        print(f"❌ Error: Permission denied for file '{file_path}'.", file=sys.stderr)
    except UnicodeDecodeError:
        print(f"❌ Error: Cannot decode '{file_path}', check file encoding.", file=sys.stderr)
    except yaml.YAMLError as e:
        print(f"❌ Error: Invalid YAML format in {file_path}\n{e}", file=sys.stderr)
    except IOError as e:
        print(f"❌ Error: I/O error occurred: {e}", file=sys.stderr)
    except Exception as e:
        print(f"❌ Unexpected error: {e}", file=sys.stderr)
    sys.exit(1)

# Validate YAML file against JSON Schema
def validate_basic_schema_of_yaml(yaml_data, schema, yaml_filename):
    """
    Validate YAML content against the given JSON Schema.
    Returns a list of errors, if any.
    """
    try:
        jsonschema.validate(instance=yaml_data, schema=schema)
        print(f"✅ [{yaml_filename}] YAML basic schema validation successful!")
    except jsonschema.exceptions.ValidationError as e:
        print(f"❌ [{yaml_filename}] YAML basic schema validation failed: {e.message}")
        print(f"🔹 Error field: {'.'.join(map(str, e.path))}")
        print(f"🔹 JSON Path: {e.json_path}")
        print(f"🔹 Expected format: {e.schema}")
        return False
    
    return True

# Validate nodes.yaml additional constraints
def validate_nodes_yaml(nodes_data):
    """
    Additional validations for nodes.yaml:
    1. Section names must be unique.
    2. service.node_id values must be unique.
    3. connect_peers must not contain duplicates.
    4. connect_peers must reference existing sections.
    5. Nodes and their peers must have the same transport.password.
    """
    seen_section_names = set()
    seen_node_ids = set()
    transport_passwords = {}

    for section_name, section_data in nodes_data.items():
        # Check section name uniqueness
        if section_name in seen_section_names:
            return f"Duplicate section name found: {section_name}"
        seen_section_names.add(section_name)

        # Check unique node_id
        node_id = section_data.get("service", {}).get("node_id")
        if node_id in seen_node_ids:
            return f"Duplicate node_id found: {node_id}"
        seen_node_ids.add(node_id)

        # Check connect_peers uniqueness and validity
        connect_peers = section_data.get("service", {}).get("connect_peers", [])
        if len(connect_peers) != len(set(connect_peers)):
            return f"Duplicate entries in connect_peers for {section_name}"

        for peer in connect_peers:
            if peer not in nodes_data:
                return f"connect_peers references non-existent node '{peer}' in {section_name}"
            # A peer is dialed at <domain>:<its listen port>, so it must listen.
            if not nodes_data[peer].get("service", {}).get("listen_endpoint"):
                return (f"connect_peers in {section_name} references '{peer}', "
                        f"which has no listen_endpoint and cannot be connected to")

        # Check transport.password consistency
        password = section_data.get("transport", {}).get("password")
        if password:
            transport_passwords[section_name] = password

    # Directly connected nodes must both define a password and it must match,
    # because the handshake token is derived from it on each side.
    for section_name, section_data in nodes_data.items():
        connect_peers = section_data.get("service", {}).get("connect_peers", [])
        for peer in connect_peers:
            if section_name not in transport_passwords:
                return f"Missing or empty transport.password in {section_name}"
            if peer not in transport_passwords:
                return f"Missing or empty transport.password in {peer}"
            if transport_passwords[peer] != transport_passwords[section_name]:
                return f"Mismatched transport.password between {section_name} and {peer}"

    return None

def build_bidirectional_peer_map(nodes_data):
    """
    Build a bidirectional peer map from nodes.yaml.
    Ensures that if A -> B in connect_peers, then B -> A is also included.
    Returns: dict[node_name] = set of peer node names
    """
    peer_map = defaultdict(set)

    for node_name, node_data in nodes_data.items():
        peers = node_data.get("service", {}).get("connect_peers", [])
        for peer in peers:
            peer_map[node_name].add(peer)
            peer_map[peer].add(node_name)  # reverse link

    return peer_map

def validate_explicit_false_peers_support_tunnel_ids(tunnels_data, nodes_data):
    """
    When an entrance rule has explicit=False, all its peers must also support
    the same tcp_tunnel_id and/or udp_tunnel_id, otherwise random forwarding
    may hit an unsupported peer.

    This function builds:
    1. peer_map: node_name -> set of peers (from nodes.yaml)
    2. node_tunnel_ids: node_name -> set of supported tunnel_ids (from tunnels.yaml)
    Then checks each entrance with explicit=False against its peers' support.
    """
    peer_map = build_bidirectional_peer_map(nodes_data)

    # Build a map of node -> tunnel_ids it participates in
    node_tunnel_ids = defaultdict(lambda: {"tcp": set(), "udp": set()})
    for section in tunnels_data.values():
        tid = section.get("tcp_tunnel_id")
        uid = section.get("udp_tunnel_id")
        for ent in section.get("entrances", []):
            node_tunnel_ids[ent["node"]]["tcp"].add(tid)
            node_tunnel_ids[ent["node"]]["udp"].add(uid)
        for fwd in section.get("forwards", []):
            node_tunnel_ids[fwd["node"]]["tcp"].add(tid)
            node_tunnel_ids[fwd["node"]]["udp"].add(uid)

    # Now validate each entrance with explicit=False
    for section_name, section in tunnels_data.items():
        tid = section.get("tcp_tunnel_id")
        uid = section.get("udp_tunnel_id")

        # An entrance is only pinned to a single peer when there is exactly one
        # forward; with several forwards it stays unpinned so any of them can
        # serve, which is the case that needs the tunnel_id support check.
        entrance_explicit_default = len(section.get("forwards", [])) <= 1

        for entrance in section.get("entrances", []):
            node_name = entrance["node"]
            explicit = entrance.get("explicit", entrance_explicit_default)
            if explicit is True:
                continue  # only validate when explicit is false

            peers = peer_map.get(node_name, set())
            for peer in peers:
                if peer not in node_tunnel_ids:
                    return f"Peer node {peer} (peer of {node_name}) is not used in any tunnel and cannot receive traffic from {section_name}"

                if tid is not None and tid not in node_tunnel_ids[peer]["tcp"]:
                    return f"Peer node {peer} (peer of {node_name}) does not support tcp_tunnel_id {tid} required by {section_name} (explicit=false)"
                if uid is not None and uid not in node_tunnel_ids[peer]["udp"]:
                    return f"Peer node {peer} (peer of {node_name}) does not support udp_tunnel_id {uid} required by {section_name} (explicit=false)"

    return None

def validate_entrance_nodes_have_domain(tunnels_data, nodes_data):
    """
    Ensures that every node listed in entrances of tunnels.yaml
    has a 'domain' field defined in nodes.yaml.
    """
    for section_name, section in tunnels_data.items():
        for entrance in section.get("entrances", []):
            node = entrance["node"]
            node_entry = nodes_data.get(node, {})
            if "domain" not in node_entry:
                return f"Node '{node}' used in entrances of '{section_name}' is missing required 'domain' in nodes.yaml"
    return None

# Validate tunnels.yaml additional constraints
def validate_tunnels_yaml(tunnels_data, nodes_data, clients_data):
    """
    Additional validations for tunnels.yaml:
    1. All tcp_tunnel_id and udp_tunnel_id must be unique across all sections.
    2. Each section's entrance node must be unique, and forward node must be unique.
    3. Each section's clients values must be unique.
    4. No duplicate listen_endpoint for the same node across all sections.
    5. Entrance and forward nodes must exist in nodes.yaml.
    6. Each entrance-forward node pair must have a valid connection in nodes.yaml.
    7. If clients.yaml is provided, every tunnel section should have "clients" key.
    8. If clients is an array, each element must be a valid key in clients_data.
    9. If explicit is false, all peers of every entrance node in the entrance rule
        must support this tcp_tunnel_id and/or udp_tunnel_id.
    10. Though schema-nodes.json has verified a node should define domain if it has
        defined listen_endpoint, here we still need to verify every entrance node
        should also have defined domain.
    """
    tunnel_ids = set()
    listen_endpoints = defaultdict(set)

    all_node_names = set(nodes_data.keys())
    if clients_data is not None:
        all_clients_keys = set(clients_data.keys())

    for section_name, section_data in tunnels_data.items():
        # Validate tunnel ID uniqueness. tcp and udp ids share one namespace:
        # a connection request carries a bare tunnel_id with no protocol tag, so
        # liteflow matches the first rule with that id and reads the protocol
        # from it. Reusing a number therefore makes one of the tunnels
        # unreachable.
        tcp_id = section_data.get("tcp_tunnel_id")
        udp_id = section_data.get("udp_tunnel_id")
        if tcp_id is None and udp_id is None:
            return (f"Tunnel {section_name} defines neither tcp_tunnel_id nor "
                    f"udp_tunnel_id, so it would produce no rules")
        if tcp_id is not None and tcp_id == udp_id:
            return (f"tcp_tunnel_id equals udp_tunnel_id ({tcp_id}) in "
                    f"{section_name}")
        if tcp_id is not None and tcp_id in tunnel_ids:
            return f"Duplicate tcp_tunnel_id: {tcp_id}"
        if udp_id is not None and udp_id in tunnel_ids:
            return f"Duplicate udp_tunnel_id: {udp_id}"
        tunnel_ids.update(tid for tid in (tcp_id, udp_id) if tid is not None)

        # Validate entrance and forward uniqueness and existence
        entrance_nodes = set()
        forward_nodes = set()
        
        for entrance in section_data.get("entrances", []):
            node_name = entrance["node"]
            listen_endpoint = entrance["listen_endpoint"]
            if node_name in entrance_nodes:
                return f"Duplicate entrance node {node_name} in {section_name}"
            # Ensure that node exists in nodes.yaml
            if node_name not in all_node_names:
                return f"Node {node_name} in entrance of {section_name} not found in nodes.yaml"
            if listen_endpoint in listen_endpoints[node_name]:
                return f"Duplicate listen_endpoint {listen_endpoint} for node {node_name}"
            listen_endpoints[node_name].add(listen_endpoint)
            entrance_nodes.add(node_name)

        for forward in section_data.get("forwards", []):
            node_name = forward["node"]
            if node_name in forward_nodes:
                return f"Duplicate forward node {node_name} in {section_name}"
            # Ensure that node exists in nodes.yaml
            if node_name not in all_node_names:
                return f"Node {node_name} in forward of {section_name} not found in nodes.yaml"
            forward_nodes.add(node_name)

        # Validate entrance-forward connectivity in nodes.yaml
        for entrance_node_name in entrance_nodes:
            for forward_node_name in forward_nodes:
                entrance_peers = nodes_data.get(entrance_node_name, {}).get("service", {}).get("connect_peers", [])
                forward_peers = nodes_data.get(forward_node_name, {}).get("service", {}).get("connect_peers", [])
                if forward_node_name not in entrance_peers and entrance_node_name not in forward_peers:
                    return f"No connectivity between entrance node {entrance_node_name} and forward node {forward_node_name} in {section_name}"
        
        # Validate clients. A tunnel without a "clients" key means "any", which
        # is what the firewall generator assumes, so its absence is not an error.
        if clients_data is not None:
            clients = section_data.get("clients", None)
            if isinstance(clients, list):
                for client in clients:
                    if client not in all_clients_keys:
                        return f"Client {client} in {section_name} does not exist in clients.yaml"

    # Validate explicit=false tunnel compatibility
    errmsg = validate_explicit_false_peers_support_tunnel_ids(tunnels_data, nodes_data)
    if errmsg:
        return errmsg
    
    errmsg = validate_entrance_nodes_have_domain(tunnels_data, nodes_data)
    if errmsg:
        return errmsg

    return None

# Validate clients.yaml additional constraints
def validate_clients_yaml(clients_data):
    """
    Additional validations for clients.yaml:
    1. Section names must be unique.
    2. Each section's values must be unique.
    """
    seen_section_names = set()

    for section_name, ip_list in clients_data.items():
        # Check section name uniqueness
        if section_name in seen_section_names:
            return f"Duplicate section name found: {section_name}"
        seen_section_names.add(section_name)

        # Check if values are unique. A section may also be the bare string
        # "any", which has no list of entries to compare.
        if isinstance(ip_list, list) and len(ip_list) != len(set(ip_list)):
            return f"Duplicate values found in {section_name}"

    return None

# Main function to validate all YAML files
# We will try to find as many errors as possible, except for file IO issue.
def main():
    current_dir = os.path.dirname(os.path.abspath(__file__))

    parser = argparse.ArgumentParser(description="liteflow-compose YAML format validation tool")

    # Allow both positional and optional named arguments
    parser.add_argument("-n", "--nodes_yaml_file", type=str,
        default=os.path.join(current_dir, "example-regular", "nodes.yaml"),
        help="Path to the nodes YAML file.")
    parser.add_argument("-t", "--tunnels_yaml_file", type=str,
        default=os.path.join(current_dir, "example-regular", "tunnels.yaml"),
        help="Path to the tunnels YAML file.")
    parser.add_argument("-c", "--clients_yaml_file", type=str,
        default=None,
        help="Path to the clients YAML file.")

    args = parser.parse_args()

    # Load JSON Schemas next to this script, so any working directory works.
    nodes_schema = load_json_schema(os.path.join(current_dir, "schema-nodes.json"))
    tunnels_schema = load_json_schema(os.path.join(current_dir, "schema-tunnels.json"))
    if args.clients_yaml_file is not None:
        clients_schema = load_json_schema(os.path.join(current_dir, "schema-clients.json"))
    else:
        clients_schema = None

    # Load YAML files
    nodes_data = load_yaml(args.nodes_yaml_file)
    tunnels_data = load_yaml(args.tunnels_yaml_file)
    if args.clients_yaml_file is not None:
        clients_data = load_yaml(args.clients_yaml_file)
    else:
        clients_data = None

    failed = False

    # Validate nodes.yaml with JSON Schema
    # Ensures:
    # 1. Correct structure (object with valid keys)
    # 2. Each section has "service" and "transport"
    # 3. Valid node_id, listen_endpoint, and password format
    if not validate_basic_schema_of_yaml(nodes_data, nodes_schema, args.nodes_yaml_file):
        failed = True

    # Validate tunnels.yaml with JSON Schema
    # Ensures:
    # 1. Sections follow correct format
    # 2. Valid tcp_tunnel_id, udp_tunnel_id, entrance, forward, and clients
    if not validate_basic_schema_of_yaml(tunnels_data, tunnels_schema, args.tunnels_yaml_file):
        failed = True

    # Validate clients.yaml with JSON Schema
    # Ensures:
    # 1. Each section is an array
    # 2. IPs and CIDR formats are correct
    if args.clients_yaml_file is not None:
        if not validate_basic_schema_of_yaml(clients_data, clients_schema, args.clients_yaml_file):
            failed = True

    # The logic checks below index into the data assuming the schemas already
    # guaranteed its shape, so stop here when the schema pass failed. Running
    # them on unvalidated data raises tracebacks instead of reporting errors.
    if failed:
        print("❌ Failed to validate one or multiple YAML files. "
              "Please check the error message.")
        sys.exit(1)

    # Additional validation
    errmsg = validate_nodes_yaml(nodes_data)
    if errmsg is not None:
        print(f"❌ [{args.nodes_yaml_file}] YAML logic validation failed: {errmsg}")
        failed = True

    errmsg = validate_tunnels_yaml(tunnels_data, nodes_data, clients_data)
    if errmsg is not None:
        print(f"❌ [{args.tunnels_yaml_file}] YAML logic validation failed: {errmsg}")
        failed = True

    if args.clients_yaml_file is not None:
        errmsg = validate_clients_yaml(clients_data)
        if errmsg is not None:
            print(f"❌ [{args.clients_yaml_file}] YAML logic validation failed: {errmsg}")
            failed = True

    # Finish successfully
    if not failed:
        print("✅ All YAML files validated successfully.")
        exit(0)
    else:
        print(f"❌ Failed to validate one or multiple YAML files. Please check the error message.")
        exit(1)

if __name__ == "__main__":
    main()
