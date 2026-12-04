module

-- Copyright (c) Microsoft Corporation. All rights reserved.
-- Licensed under the Apache 2.0 License.

public import Consensus.Replay.Groups

import Lean.Data.Json.FromToJson.Basic
import Lean.Data.Json.Printer

public section

open Lean Consensus.Replay

def main (args : List String) : IO UInt32 := do
  try
    let (flags, paths) := args.partition (·.startsWith "--")
    match flags.eraseDups, paths with
    | flags, [path] =>
        unless flags.all (· == "--lenient") do
          IO.eprintln s!"unknown option {flags}"
          return 2
        let lenient := flags.contains "--lenient"
        let records ← readLog path
        let result := do
          let (streams, declared) ← prepareEvents (← records)
          let reduced ← reduce streams declared lenient
          let result ← validate reduced.header reduced.queues lenient
          return (reduced.watermark result.ran, result)
        match result with
        | .error error => IO.eprintln s!"{path}: {error}"; return 1
        | .ok (watermark, result) =>
            let result :=
              Json.mkObj
                [
                  ("status", toJson "ok"),
                  ("watermark", toJson watermark),
                  ("groups", toJson result.ran.sum),
                  ("actions", toJson result.actions),
                  ("observations", toJson result.observations),
                  ("unsent", toJson result.unsent)
                ]
            IO.println result.compress
            return 0
    | _, _ =>
        IO.eprintln "usage: consensus-replay [--lenient] TRACE.msgpack"; return 2
  catch error =>
    IO.eprintln s!"{error}"
    return 1
