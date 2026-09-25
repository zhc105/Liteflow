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

"""
This script generates JSON configuration files for nodes based on YAML input.
It processes two YAML files:
  1. One defining node configurations
  2. One defining tunnel configurations

Each node gets a corresponding JSON file with its service, transport, and tunnel rules.

Command-line arguments:
  - `-n, --nodes FILE` : Path to the nodes YAML file (default: 'nodes.yaml')
  - `-t, --tunnels FILE` : Path to the tunnels YAML file (default: 'tunnels.yaml')
  - `output_dir` : Output directory for generated JSON files (default: 'output_configs')
"""

import yaml
import json
import sys
import os
import subprocess
import argparse

def split_endpoint(endpoint):
    """Split an endpoint string into (host, port).

    Handles IPv4 `1.2.3.4:80` and bracketed IPv6 `[::1]:80`, both of which the
    schemas accept. Returns the port as an int.
    """
    if endpoint is None:
        raise ValueError("endpoint is missing")
    text = str(endpoint).strip()
    if text.startswith("["):
        host, sep, port = text.rpartition("]:")
        if not sep:
            raise ValueError(f"malformed IPv6 endpoint '{endpoint}'")
        return host[1:], int(port)
    host, sep, port = text.rpartition(":")
    if not sep:
        raise ValueError(f"malformed endpoint '{endpoint}' (expected host:port)")
    return host, int(port)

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

def generate_node_configs(node_file, tunnel_file, output_dir):
    """Generate JSON configuration files for nodes based on YAML input."""
    # Load node and tunnel configurations
    nodes_data = load_yaml(node_file)
    tunnels_data = load_yaml(tunnel_file)

    # Create node_name -> node_id mapping
    node_name_to_id = {
        node_name: node_info.get("service", {}).get("node_id")
        for node_name, node_info in nodes_data.items()
    }

    # Iterate over each node
    for node_name, node_config in nodes_data.items():
        node_id = node_config['service']['node_id']
        node_domain = node_config.get("domain", "")
        
        # Split listen_endpoint into address and port
        service_config = node_config.get("service", {}).copy()
        if "listen_endpoint" in service_config:
            listen_addr, listen_port = split_endpoint(service_config["listen_endpoint"])
            service_config["listen_addr"] = listen_addr
            service_config["listen_port"] = listen_port
            del service_config["listen_endpoint"]

        # Convert connect_peers node names to domain:port format. A peer must be
        # a listener, otherwise there is no port to dial.
        if "connect_peers" in service_config:
            resolved_peers = []
            for peer in service_config["connect_peers"]:
                if peer not in nodes_data:
                    print(f"❌ Error: '{node_name}'.connect_peers references unknown "
                          f"node '{peer}'.", file=sys.stderr)
                    sys.exit(1)
                peer_endpoint = nodes_data[peer].get("service", {}).get("listen_endpoint")
                if not peer_endpoint:
                    print(f"❌ Error: '{node_name}'.connect_peers references '{peer}', "
                          f"which has no listen_endpoint and cannot be connected to.",
                          file=sys.stderr)
                    sys.exit(1)
                _, peer_port = split_endpoint(peer_endpoint)
                resolved_peers.append(
                    f"{nodes_data[peer].get('domain', peer)}:{peer_port}")
            service_config["connect_peers"] = resolved_peers
            if not service_config["connect_peers"]:
                del service_config["connect_peers"]
        
        # Construct JSON structure
        config = {
            "service": service_config,
            "transport": node_config.get("transport", {}),
            "entrance_rules": [],
            "forward_rules": []
        }
        
        # Process entrance and forward rules for this node.
        #
        # `explicit` decides whether the generated rule pins the peer's node_id.
        # A rule with node_id targets exactly one remote node; a rule without it
        # lets liteflow pick any connected peer, which is what makes a tunnel
        # fault-tolerant. The default therefore follows the topology: pin when
        # there is only one node on the other side, leave unpinned when there are
        # several (otherwise the extra peers could never be used).
        for tunnel_name, tunnel in tunnels_data.items():
            entrances = tunnel.get("entrances", [])
            forwards = tunnel.get("forwards", [])
            has_multiple_entrances = len(entrances) > 1
            has_multiple_forwards = len(forwards) > 1
            entrance_explicit_default = not has_multiple_forwards
            forward_explicit_default = not has_multiple_entrances

            for entrance in entrances:
                if node_name_to_id[entrance["node"]] == node_id:
                    listen_addr, listen_port = split_endpoint(entrance["listen_endpoint"])
                    pin_entrance = entrance.get("explicit", entrance_explicit_default)
                    for forward in forwards:
                        for id_key, protocol in (("tcp_tunnel_id", "tcp"),
                                                 ("udp_tunnel_id", "udp")):
                            if id_key not in tunnel:
                                continue
                            entrance_rule = {
                                "tunnel_id": tunnel[id_key],
                                "listen_addr": listen_addr,
                                "listen_port": listen_port,
                                "protocol": protocol
                            }
                            if pin_entrance:
                                entrance_rule["node_id"] = node_name_to_id[forward["node"]]
                            config["entrance_rules"].append(entrance_rule)
                        # A fault-tolerant entrance emits one unpinned rule that
                        # covers every forward, so stop after the first one.
                        if not pin_entrance:
                            break

            for forward in forwards:
                if node_name_to_id[forward["node"]] == node_id:
                    dest_addr, dest_port = split_endpoint(forward["destination_endpoint"])
                    pin_forward = forward.get("explicit", forward_explicit_default)
                    for entrance in entrances:
                        for id_key, protocol in (("tcp_tunnel_id", "tcp"),
                                                 ("udp_tunnel_id", "udp")):
                            if id_key not in tunnel:
                                continue
                            forward_rule = {
                                "tunnel_id": tunnel[id_key],
                                "destination_addr": dest_addr,
                                "destination_port": dest_port,
                                "protocol": protocol
                            }
                            if pin_forward:
                                forward_rule["node_id"] = node_name_to_id[entrance["node"]]
                            config["forward_rules"].append(forward_rule)
                        # A fault-tolerant forward accepts any entrance, so a
                        # single unpinned rule is enough.
                        if not pin_forward:
                            break

        config["entrance_rules"].sort(key=lambda rule: (rule["tunnel_id"], rule["protocol"]))
        config["forward_rules"].sort(key=lambda rule: (rule["tunnel_id"], rule["protocol"]))

        os.makedirs(output_dir, exist_ok=True)
        output_path = os.path.join(output_dir, f"{node_name}.conf")
        with open(output_path, "w", encoding="utf-8") as json_file:
            json.dump(config, json_file, indent=4)
        print(f"✅ Generated {output_path}.")
    
if __name__ == "__main__":
    current_dir = os.path.dirname(os.path.abspath(__file__))

    parser = argparse.ArgumentParser(description="Generate node JSON configurations from YAML files.")
    parser.add_argument("-n", "--nodes_yaml_file", type=str,
        default=os.path.join(current_dir, "example-regular", "nodes.yaml"),
        help="Path to the nodes YAML file.")
    parser.add_argument("-t", "--tunnels_yaml_file", type=str,
        default=os.path.join(current_dir, "example-regular", "tunnels.yaml"),
        help="Path to the tunnels YAML file.")
    parser.add_argument("output_dir", type=str, nargs="?",
        default=os.path.join(current_dir, "example-regular", "output"),
        help="Output directory for generated JSON files.")
    
    args = parser.parse_args()

    validate_script = os.path.join(current_dir, "validate-yamls.py")
    validate_args = ["--nodes_yaml_file", args.nodes_yaml_file, "--tunnels_yaml_file", args.tunnels_yaml_file]
    # sys.executable keeps the validator on the same interpreter as this script;
    # a bare "python" may be Python 2 or absent entirely.
    result = subprocess.run([sys.executable, validate_script] + validate_args,
                            stdout=sys.stdout, stderr=sys.stderr)
    exit_code = result.returncode
    if exit_code != 0:
        sys.exit(exit_code)

    generate_node_configs(args.nodes_yaml_file, args.tunnels_yaml_file, args.output_dir)
