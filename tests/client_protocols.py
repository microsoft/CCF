# Copyright (c) Microsoft Corporation. All rights reserved.
# Licensed under the Apache 2.0 License.
import difflib
import os
import re
import subprocess

import infra.e2e_args
import infra.interfaces
import infra.net
import infra.network
import infra.proc
import suite.test_requirements as reqs


def compare_golden(report_basename, golden_filename):
    script_path = os.path.realpath(__file__)
    script_dir = os.path.dirname(script_path)
    golden_file = os.path.join(script_dir, golden_filename)
    print(f"Comparing output to golden file: {golden_file}")

    # Read both files into arrays
    with open(golden_file, encoding="utf-8") as g:
        golden = g.readlines()
    with open(f"{report_basename}.csv", encoding="utf-8") as o:
        output = o.readlines()

    # Golden file is clean of random output (IP address, hashes)
    # New log needs to clean of random output
    reIPADDR = re.compile(r"\d+\.\d+\.\d+\.\d+(?::\d+)? *")
    reIPPORT = re.compile(r"\d+\.\d+\.\d+\.\d+/\d+\.\d+\.\d+\.\d+\",\"\d+")
    reDATETIME = re.compile(r"\d{4}-\d{2}-\d{2} \d{2}:\d{2}")
    reHASH = re.compile(r"[0-9A-F]{30,}")
    reCERT = re.compile(r"BEGIN CERTIFICATE.*END CERTIFICATE")
    reSERIAL = re.compile(r".*cert_serialNumberLen.*")
    filtered = []
    for line in output:
        line = re.sub(reIPPORT, "", line)
        line = re.sub(reIPADDR, "", line)
        line = re.sub(reDATETIME, "", line)
        line = re.sub(reHASH, "", line)
        line = re.sub(reCERT, "", line)
        if re.match(reSERIAL, line):
            # Length of serial number may vary if last bytes are zeros
            # so ignore it altogether
            line = re.sub(r"[1-9][0-9]", "", line)
        filtered.append(line)

    # Diff stable output on both files
    success = True
    for line in difflib.unified_diff(
        golden, filtered, fromfile="Golden", tofile="Output", lineterm=""
    ):
        print(line)
        success = False

    # If not the same, write to a new report
    # to make it easier to update the golden file
    if success:
        print("Comparison successful")
    else:
        dump_file = f"new_{report_basename}.csv"
        print(f"Comparison failed. Dumping the current output to {dump_file}")
        with open(dump_file, "w+", encoding="UTF-8") as out:
            print(f"To update the golden file, run: mv {dump_file} {golden_file}")
            out.writelines(filtered)

    return success


def cond_removal(file):
    if os.path.exists(file):
        os.remove(file)


@reqs.description("Running TLS test against CCF")
@reqs.at_least_n_nodes(1)
def test_tls(network, args, interface_name, golden_filename):
    node = network.nodes[0]
    endpoint = f"https://{node.get_public_rpc_address(interface_name)}"
    app_name = os.path.basename(args.package)
    report_basename = f"tls_report_{app_name}_{interface_name}"
    if (
        app_name == "logging_compatible"
        and interface_name == infra.interfaces.PRIMARY_RPC_INTERFACE
    ):
        report_basename = "tls_report"
    report_csv = f"{report_basename}.csv"
    for extension in ("csv", "html", "json", "log"):
        cond_removal(f"{report_basename}.{extension}")
    r = subprocess.run(
        [
            "testssl/testssl.sh",
            "--add-ca",
            network.cert_path,
            "--outfile",
            report_basename,
            endpoint,
        ],
        check=False,
    )
    assert r.returncode == 0
    # Sort csv output lines to simplify comparison
    subprocess.run(["sort", "--stable", report_csv, "-o", report_csv], check=True)
    assert compare_golden(report_basename, golden_filename)


def run(args):
    args.nodes = infra.e2e_args.nodes(args, 1)
    primary = args.nodes[0].get_primary_interface()
    if args.package.endswith("/logging_compatible"):
        primary.tls_mode = "Compatible"
    secondary = infra.interfaces.RPCInterface(
        host=primary.host,
        tls_mode="RequirePQ",
    )
    args.nodes[0].rpc_interfaces = {
        infra.interfaces.PRIMARY_RPC_INTERFACE: primary,
        infra.interfaces.SECONDARY_RPC_INTERFACE: secondary,
    }
    with infra.network.network(
        args.nodes, args.binary_dir, args.debug_nodes, pdb=args.pdb
    ) as network:
        network.start_and_open(args)
        for interface_name, interface in args.nodes[0].rpc_interfaces.items():
            requires_pq = interface.tls_mode == "RequirePQ"
            golden_filename = (
                "tls_report_pq_azure_linux.csv"
                if requires_pq
                else "tls_report_azure_linux.csv"
            )
            test_tls(network, args, interface_name, golden_filename)


if __name__ == "__main__":
    args = infra.e2e_args.cli_args()
    label = args.label
    for app_name in ("logging_compatible", "logging"):
        args.package = f"samples/apps/logging/{app_name}"
        args.label = f"{label}_{app_name}"
        run(args)
