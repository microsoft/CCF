#!/usr/bin/env python3
# Copyright (c) Microsoft Corporation. All rights reserved.
# Licensed under the Apache 2.0 License.
"""Check single-node consensus trace validation on complete, cut and altered traces."""

import copy
import json
import subprocess
import sys
import tempfile
from pathlib import Path


def main(executable):
    here = Path(__file__).resolve().parent
    fixtures = here / "fixtures"
    pack = here.parents[2] / "scripts" / "pack-trace.py"
    with tempfile.TemporaryDirectory() as tmp:
        trace = Path(tmp) / "trace.msgpack"

        def replay(raw_bytes, *args, error=False):
            with trace.open("wb") as stream:
                subprocess.run(
                    [sys.executable, pack], input=raw_bytes, stdout=stream, check=True
                )
            proc = subprocess.run(
                [executable, *args, trace], text=True, capture_output=True, check=False
            )
            if proc.returncode != int(error):
                raise RuntimeError(
                    f"{args}: {proc.returncode}: {proc.stdout}{proc.stderr}"
                )
            return proc.stderr if error else json.loads(proc.stdout)

        history = [
            json.loads(line)
            for line in (fixtures / "valid" / "replication.ndjson")
            .read_bytes()
            .splitlines()
        ]

        def raw(records, *more):
            return b"\n".join(json.dumps(r).encode() for r in [*records, *more])

        def without(*m_ts):
            return [r for r in history if r["m_ts"] not in m_ts]

        def altered(m_ts, **fields):
            records = copy.deepcopy(history)
            next(r for r in records if r["m_ts"] == m_ts)["msg"].update(fields)
            return records

        # All nodes validate independently in single-node mode, or one via --node.
        assert replay(raw(history), "--mode=single-node")["watermark"] == 1
        assert replay(raw(history), "--mode=complete")["watermark"] == 1
        assert replay(raw(history), "--mode=single-node", "--node=0")["watermark"] == 1
        assert replay(raw(history), "--mode=single-node", "--node=1")["watermark"] == 1

        # A lone follower trace needs no bootstrap node, sender, or --node flag.
        follower_only = [r for r in history if r["msg"].get("st", {}).get("id") == "1"]
        assert replay(raw(follower_only), "--mode=single-node")["watermark"] == 1

        # Unknown node fails; bad flag combinations exit 2.
        assert "not found" in replay(
            raw(history), "--mode=single-node", "--node=99", error=True
        )
        for bad_args in (
            ("--mode=bogus",),
            ("--mode=single-node", "--schedule"),
            ("--node=0",),
        ):
            proc = subprocess.run(
                [executable, *bad_args, trace],
                text=True,
                capture_output=True,
                check=False,
            )
            assert proc.returncode == 2, (bad_args, proc.stderr)

        # Receiving the same batch again holds its entries and traces applying none.
        again = copy.deepcopy([r for r in history if r["m_ts"] in (23, 27)])
        for record, m_ts in zip(again, (30, 31)):
            record["m_ts"] = m_ts
        again[0]["msg"]["st"].update(li=4, ci=2)
        assert (
            replay(raw(history, *again), "--mode=single-node", "--node=1")["watermark"]
            == 1
        )

        # A later event of the follower, after which its last group is not final.
        later = copy.deepcopy(next(r for r in history if r["m_ts"] == 15))
        later["m_ts"] = 99

        # Cut before the follower's last send: the incomplete final group earns no credit.
        replay(raw(without(27)), "--mode=single-node", "--node=1", error=True)
        cut = replay(raw(without(27)), "--mode=single-node", "--node=1", "--lenient")
        assert (cut["groups"], cut["watermark"]) == (2, 6 / 10), cut
        # Cut before the follower traces the last applied entry.
        assert (
            round(
                replay(
                    raw(history[:26]), "--mode=single-node", "--node=1", "--lenient"
                )["watermark"],
                5,
            )
            == 0.66667
        )
        # Join cut inside its rule is not reduced.
        assert (
            round(
                replay(
                    raw(history[:17]), "--mode=single-node", "--node=1", "--lenient"
                )["watermark"],
                5,
            )
            == 0.66667
        )
        # Only a final group may be incomplete.
        replay(
            raw(without(27), later),
            "--mode=single-node",
            "--node=1",
            "--lenient",
            error=True,
        )
        # Its response shows the follower was past an entry it did not trace.
        assert "did not trace" in replay(
            raw(without(26)), "--mode=single-node", "--node=1", "--lenient", error=True
        )

        # Contradictions in applied entries fail in either mode.
        for records in [
            without(24, 25, 27),  # entry applied after a gap
            altered(24, vw=3),  # entry in another view than its packet
        ]:
            assert "do not follow" in replay(
                raw(records), "--mode=single-node", "--node=1", "--lenient", error=True
            )

        # Reduction errors reject strictly and stop reduction when lenient.
        for records, reason in [
            (altered(24, frm="1"), "expected an entry from 0"),
            (altered(16, vw=7), "another view"),
            (altered(16, th=[2, 1]), "out of order"),
            (altered(14, idx=99), "outside the snapshot"),
            (altered(16, th=[1, 1, 99]), "outside the snapshot"),
        ]:
            assert reason in replay(
                raw(records), "--mode=single-node", "--node=1", error=True
            ), reason
            assert (
                replay(raw(records), "--mode=single-node", "--node=1", "--lenient")[
                    "watermark"
                ]
                < 1
            )

    print("Single-node replay checks passed.")


if __name__ == "__main__":
    main(sys.argv[1])
