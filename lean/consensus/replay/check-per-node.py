#!/usr/bin/env python3
# Copyright (c) Microsoft Corporation. All rights reserved.
# Licensed under the Apache 2.0 License.
"""Check what replay accepts of a capture which was cut short, and of one altered."""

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

        def write(raw):
            with trace.open("wb") as stream:
                subprocess.run(
                    [sys.executable, pack], input=raw, stdout=stream, check=True
                )

        def replay(raw, *args, error=False):
            write(raw)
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

        # A later event of the follower, after which its last group is not final.
        later = copy.deepcopy(next(r for r in history if r["m_ts"] == 15))
        later["m_ts"] = 99

        # A node validates alone, but its receive needs a send of the leader, unless
        # the leader's trace may have ended before it.
        assert "no node traced sending" in replay(raw(without(21, 22)), error=True)
        unsent = replay(raw(without(21, 22)), "--lenient")
        assert (unsent["watermark"], unsent["unsent"]) == (1, 1), unsent
        # It holds the entries of a packet it receives again, so traces applying none.
        again = copy.deepcopy([r for r in history if r["m_ts"] in (23, 27)])
        for record, m_ts in zip(again, (30, 31)):
            record["m_ts"] = m_ts
        again[0]["msg"]["st"].update(li=4, ci=2)
        # The leader sent the packet once.
        replay(raw(history, *again), error=True)
        assert replay(raw(history, *again), "--lenient")["watermark"] == 1
        # The follower applies another configuration than the leader appended, behind
        # the signature which both hold: an error wherever the capture ends.
        nodes = {"0": {}, "1": {}, "2": {}}
        for args in [(), ("--lenient",)]:
            assert "different entries behind the signature at index 4" in replay(
                raw(altered(25, nds=nodes)), *args, error=True
            )

        # The capture ends before the follower's last send: the group earns no credit.
        replay(raw(without(27)), error=True)
        cut = replay(raw(without(27)), "--lenient")
        assert (cut["groups"], cut["watermark"]) == (8, 6 / 10), cut
        # Nor does a group whose last entry the follower had yet to trace.
        assert round(replay(raw(history[:26]), "--lenient")["watermark"], 5) == 0.66667
        # A join which ends inside its rule is not reduced.
        assert round(replay(raw(history[:17]), "--lenient")["watermark"], 5) == 0.66667
        # Only a final group may be incomplete.
        replay(raw(without(27), later), "--lenient", error=True)
        # Its response shows that the follower was past an entry it did not trace.
        assert "did not trace" in replay(raw(without(26)), "--lenient", error=True)

        # What the trace does show must agree with the model, wherever it is.
        for records in [
            without(24, 25, 27),  # an entry applied after a gap
            altered(24, vw=3),  # in another view than its packet
        ]:
            assert "do not follow" in replay(raw(records), "--lenient", error=True)
        # Reduction ends at an event which no rule reads, and must not unless lenient.
        for records, reason in [
            (altered(24, frm="1"), "expected an entry from 0"),
            (altered(16, vw=7), "another view"),  # than the snapshot's history gives
            (altered(16, th=[2, 1]), "out of order"),
            (altered(14, idx=99), "outside the snapshot"),
            (altered(16, th=[1, 1, 99]), "outside the snapshot"),
        ]:
            assert reason in replay(raw(records), error=True), reason
            assert replay(raw(records), "--lenient")["watermark"] < 1
    print("Per-node replay checks passed.")


if __name__ == "__main__":
    main(sys.argv[1])
