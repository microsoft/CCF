module

-- Copyright (c) Microsoft Corporation. All rights reserved.
-- Licensed under the Apache 2.0 License.

public import MidTrace.Encoder.PureAst
public import MidTrace.Encoder.GenLower

@[expose] public section

namespace Consensus.MidTrace.Gen

structure Pool where
  ir : Dag.Ir := {}
  memo : Std.HashMap Tm Smt.Tm := {}

def nodeFor (ir : Dag.Ir) (op : Op) (s : Srt) (args : Array Smt.Tm) : Dag.Node :=
  let bound :=
    match op with
    | .lam | .fold _ => #[Dag.bvarId args[0]!]
    | .scan => #[Dag.bvarId args[0]!, Dag.bvarId args[1]!]
    | _ => #[]
  let bvs :=
    if op == .bvar then
      #[ir.nodes.size]
    else
      (args.foldl (fun u t => Dag.unionBvs u (Dag.bvsOf ir t)) #[]).filter
        (!bound.contains ·)
  { op, srt := s, args, bvs }

def Pool.record (p : Pool) (t : Tm) (node : Dag.Node) : Pool :=
  -- Read the old size before `push`, so the native array stays uniquely owned.
  let id := p.ir.nodes.size
  let memo := p.memo.insert t (.ref id)
  { memo, ir := { p.ir with nodes := p.ir.nodes.push node } }

mutual
  def compile (p : Pool) : Tm → Smt.Tm × Pool
    | .int x => (.int x, p)
    | .bool b => (.bool b, p)
    | .ref i _ => (.ref i, p)
    | t@(.app _ op s args) =>
        match p.memo[t]? with
        | some a => (a, p)
        | none =>
            let (as, q) := compileArgs p args
            (.ref q.ir.nodes.size, q.record t (nodeFor q.ir op s as.toArray))

  def compileArgs (p : Pool) : Args → List Smt.Tm × Pool
    | .nil => ([], p)
    | .cons t ts =>
        let (a, p) := compile p t
        let (as, p) := compileArgs p ts
        (a :: as, p)
end

def initPool (p : Program) : Pool :=
  let nodes :=
    p.inputs.map fun (op, srt) => ({ op, srt, bvs := #[], args := #[] } : Dag.Node)
  { ir := { nodes, falsified := p.falsified } }

def emit (p : Pool) (cmd : Dag.Cmd) : Pool :=
  { p with ir := { p.ir with cmds := p.ir.cmds.push cmd } }

def compileCmd (p : Pool) : Command → Pool
  | .instr i => emit p (.instr i)
  | .require t why =>
      let (a, q) := compile p t
      emit q (.require a why)

/-- Canonicalize physically shared subtrees before any structural map lookup. The
hash is already cached, and `withPtrEq` makes equal canonical keys constant-time.
Input IDs stay fixed so the witness decoder can look up the original declarations. -/
def reify (p : Program) : Dag.Ir :=
  ((ShareCommon.shareCommon' p.cmds).foldl compileCmd (initPool p)).ir

/-- The interactive lowering tests also request values of non-asserted terms. -/
def reifyTerms (p : Program) (outputs : Array Tm) : Array Smt.Tm × Dag.Ir :=
  Id.run do
    let (cmds, outputs) := ShareCommon.shareCommon' (p.cmds, outputs)
    let mut pool := cmds.foldl compileCmd (initPool p)
    let mut out := #[]
    for t in outputs do
      let (a, q) := compile pool t
      pool := q
      out := out.push a
    return (out, pool.ir)

end Consensus.MidTrace.Gen
