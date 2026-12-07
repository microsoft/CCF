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
        let modeFlag := "--mode="
        let nodeFlag := "--node="
        let modes := flags.filterMap (·.dropPrefix? modeFlag |>.map (·.toString))
        let nodes := flags.filterMap (·.dropPrefix? nodeFlag |>.map (·.toString))
        unless flags.all
                  (fun f =>
                    ["--schedule", "--lenient"].contains f
                    || f.startsWith modeFlag
                    || f.startsWith nodeFlag)
                && modes.length ≤ 1
                && nodes.length ≤ 1 do
          IO.eprintln s!"unknown option {flags}"
          return 2
        let mode := modes.headD "complete"
        unless mode == "complete" || mode == "single-node" do
          IO.eprintln s!"unknown mode '{mode}' (expected 'complete' or 'single-node')"
          return 2
        let lenient := flags.contains "--lenient"
        if mode == "single-node" && flags.contains "--schedule" then
          IO.eprintln "--schedule is not supported with --mode=single-node"
          return 2
        if mode == "complete" && !nodes.isEmpty then
          IO.eprintln "--node requires --mode=single-node"
          return 2
        let records ← readLog path
        let (result, ran) :=
          if mode == "single-node" then
            let result := do
              let (streams, declared) ← prepareEvents (← records)
              let streams ←
                match nodes with
                | [target] =>
                    let some stream :=
                      streams.find?
                        fun s => s[0]?.any (fun (e : Event) => e.node == target)
                    | throw s!"node '{target}' not found in trace"
                    pure #[stream]
                | _ => pure streams
              let mut watermark : Float := 1
              let mut ran := #[]
              let mut actions := 0
              let mut observations := 0
              for stream in streams do
                let reduced ← reduceNode stream declared lenient
                let result ← validateNode reduced.header reduced.queues[0]! lenient
                watermark := min watermark (reduced.watermark result.ran)
                ran := ran ++ result.ran
                actions := actions + result.actions
                observations := observations + result.observations
              return (watermark, ({ ran, actions, observations } : Result))
            (result, #[])
          else
            let reduced := do
              let (streams, declared) ← prepareEvents (← records)
              reduce streams declared lenient
            match reduced with
            | .error error => (Except.error error, #[])
            | .ok reduced =>
                let (result, ran) :=
                  (schedule reduced.header reduced.queues lenient).run.run #[]
                (
                  result.map
                    fun (result : Result) => (reduced.watermark result.ran, result),
                  ran
                )
        if flags.contains "--schedule" then
          for group in ran do
            IO.eprintln s!"{group.ts.getD group.m_ts} node '{group.node}' {group.label}"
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
                  ("observations", toJson result.observations)
                ]
            IO.println result.compress
            return 0
    | _, _ =>
        IO.eprintln
          "usage: consensus-replay [--mode=complete|single-node] [--node=NODE] [--schedule] [--lenient] TRACE.msgpack"
          ;
        return 2
  catch error =>
    IO.eprintln s!"{error}"
    return 1
