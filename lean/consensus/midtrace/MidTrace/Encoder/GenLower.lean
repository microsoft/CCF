module

-- Copyright (c) Microsoft Corporation. All rights reserved.
-- Licensed under the Apache 2.0 License.

public import MidTrace.Encoder.GenIr

@[expose] public section

/-!
# Lowering the intermediate form

Generic rewrites from `GenIr` to scalar SMT terms, applied in
command order so that each one sees the intervals narrowed by earlier hard
requirements (`SmtCore`):

* Demand-driven cells: an array is never expanded; a read of cell `k` walks
  the array's definition (`store` chains skip stores whose index interval
  excludes `k`; `lam` substitutes; `scan` unrolls from the last known cell),
  and base arrays get one fresh constant per cell actually read.
* Reads at a symbolic index become a case split over the index's interval.
* Folds are unrolled over the interval of their bounds; `last`/`first`/
  `any`/`all` stop at the first literal decision.
* `ite` lowers only the live branch when the condition is known.
-/

namespace Consensus.MidTrace.Gen

open Consensus.MidTrace.Smt (Tm M)

/-- A lowered array. -/
inductive AV where
  /-- A `store`, `lam` or `scan` node, with the values of its free bound variables. -/
  | node (id : Nat) (env : Array Tm)
  /-- The cells of base array `id` below outer indices `path`. -/
  | base (id : Nat) (path : Array Int)
  | zero (srt : Srt)
  | ite (c : Tm) (a b : Nat)
deriving BEq, Hashable, Inhabited

inductive Val where
  | s (t : Tm)
  /-- An interned `AV`. -/
  | a (av : Nat)
deriving BEq, Hashable, Inhabited

structure LState where
  /-- Highest cell index already computed for each scan array. -/
  scans : Std.HashMap Nat Int := {}
  avs : Array AV := #[]
  avCons : Std.HashMap AV Nat := {}
  /-- Lowered closed nodes. -/
  memo : Std.HashMap Nat Val := {}
  /-- Lowered nodes under bound variables, by their values; cleared per command. -/
  bound : Std.HashMap (Nat × Array Tm) Val := {}
  cells : Std.HashMap (Nat × Int) Val := {}
  /-- Base array, outer path, index, constant. -/
  baseCells : Array (Nat × Array Int × Int × Tm) := #[]
  /-- Fold indices evaluated. -/
  points : Nat := 0

abbrev LM := ReaderT Ir (StateT LState M)

abbrev BEnv := Std.HashMap Nat Tm

/-- The widest case split for a read, scan, or fold. -/
def SPLIT_LIMIT : Int := 100000

def intern (av : AV) : LM Nat := do
  if let some id := (← get).avCons[av]? then return id
  modifyGet
    fun s =>
      (
        s.avs.size,
        { s with avs := s.avs.push av, avCons := s.avCons.insert av s.avs.size }
      )

def avOf (id : Nat) : LM AV := do
  return (← get).avs[id]!

def srtAfter (srt : Srt) : Nat → Srt
  | 0 => srt
  | depth + 1 => srtAfter srt.elem depth

/-- The sort of array `id`. An `ite` is interned after its branches. -/
def avSrt (id : Nat) : LM Srt := do
  match ← avOf id with
  | .node n _ => return (← read).nodes[n]!.srt
  | .base n path => return srtAfter (← read).nodes[n]!.srt path.size
  | .zero srt => return srt
  | .ite _ a _ =>
      if a < id then
        avSrt a
      else
        Smt.unsupported "an array interned before its branches"
        return .int
termination_by id

def defaultVal (srt : Srt) : LM Val := do
  match srt with
  | .bool => return .s (.bool false)
  | .int => return .s (.int 0)
  | .arr .. => return .a (← intern (.zero srt))

def iteVal (c : Tm) (a b : Val) : LM Val := do
  match ← Smt.norm c with
  | .bool true => return a
  | .bool false | .int _ => return b
  | c =>
      match a, b with
      | .s x, .s y => return .s (← Smt.iteT c x y)
      | .a x, .a y => if x == y then return a else return .a (← intern (.ite c x y))
      | _, _ => return a

def bindEnv (bvs : Array Nat) (values : Array Tm) : BEnv :=
  Id.run do
    let mut env : BEnv := {}
    for (b, v) in bvs.zip values do
      env := env.insert b v
    return env

/-- Gives up on the instruction because lowering nested deeper than its fuel allows. -/
def exhausted {α : Type} (fallback : α) : LM α := do
  Smt.unsupported "lowering recursion limit reached"
  return fallback

def setTop (av : Nat) (k : Int) : LM Unit :=
  modify fun s => { s with scans := s.scans.insert av (max (s.scans.getD av 0) k) }

def baseCell (id : Nat) (path : Array Int) (k : Int) : LM Val := do
  let node := (← read).nodes[id]!
  let .arrVar lo hi := node.op | unreachable!
  let srt := srtAfter node.srt (path.size + 1)
  match srt with
  | .arr .. => return .a (← intern (.base id (path.push k)))
  | _ =>
      let t ← if srt == .bool then Smt.declareBool else Smt.declare false lo hi
      modify fun s => { s with baseCells := s.baseCells.push (id, path, k, t) }
      return .s t

/-!
## Lowering

The functions of `Fuel` call each other, so each takes `fuel`, the number of nested calls
it may still make, and passes on one less. One that has none left gives up (`exhausted`).
The store walks need no fuel: a store's array has an older node, so they end within the
number of nodes, and stopping one early only skips less.
-/

namespace Fuel

mutual
  def lowerV (fuel : Nat) (env : BEnv) (t : Tm) : LM Val := do
    let fuel + 1 := fuel | exhausted (.s (.int 0))
    match t with
    | .ref id => lowerNode fuel env id
    | t => return .s t
  termination_by structural fuel

  def lowerS (fuel : Nat) (env : BEnv) (t : Tm) : LM Tm := do
    let fuel + 1 := fuel | exhausted (.int 0)
    match ← lowerV fuel env t with
    | .s t => return t
    | .a _ =>
        Smt.unsupported "an array where a scalar was expected"
        return .int 0
  termination_by structural fuel

  def lowerA (fuel : Nat) (env : BEnv) (t : Tm) : LM Nat := do
    let fuel + 1 := fuel | do exhausted (← intern (.zero (.arr .int)))
    match ← lowerV fuel env t with
    | .a av => return av
    | .s _ =>
        Smt.unsupported "a scalar where an array was expected"
        intern (.zero (.arr .int))
  termination_by structural fuel

  def lowerNode (fuel : Nat) (env : BEnv) (id : Nat) : LM Val := do
    let fuel + 1 := fuel | exhausted (.s (.int 0))
    let node := (← read).nodes[id]!
    if node.op == .bvar then return .s (env.getD id (.int 0))
    if node.bvs.isEmpty then
      if let some v := (← get).memo[id]? then return v
      let v ← compute fuel env id node
      modify fun s => { s with memo := s.memo.insert id v }
      return v
    else
      let key := (id, node.bvs.map fun b => env.getD b (.int 0))
      if let some v := (← get).bound[key]? then return v
      let v ← compute fuel env id node
      modify fun s => { s with bound := s.bound.insert key v }
      return v
  termination_by structural fuel

  def compute (fuel : Nat) (env : BEnv) (id : Nat) (node : Node) : LM Val := do
    let fuel + 1 := fuel | exhausted (.s (.int 0))
    let args := node.args
    match node.op with
    | .var lo hi selector =>
        let t ← Smt.declare (node.srt == .bool) lo hi
        if selector then
          if let .ref x := t then
            modifyThe Smt.Enc fun enc => { enc with selectors := enc.selectors.insert x }
        return .s t
    | .arrVar .. => return .a (← intern (.base id #[]))
    | .zero srt => defaultVal srt
    | .bvar => return .s (env.getD id (.int 0))
    | .not => return .s (← Smt.notT (← lowerS fuel env args[0]!))
    | .and =>
        let mut parts := #[]
        for arg in args do
          let v ← Smt.norm (← lowerS fuel env arg)
          if v == .bool false then return .s v
          parts := parts.push v
        return .s (← Smt.andL parts.toList)
    | .or =>
        let mut parts := #[]
        for arg in args do
          let v ← Smt.norm (← lowerS fuel env arg)
          if v == .bool true then return .s v
          parts := parts.push v
        return .s (← Smt.orL parts.toList)
    | .ite =>
        match ← Smt.norm (← lowerS fuel env args[0]!) with
        | .bool true => lowerV fuel env args[1]!
        | .bool false | .int _ => lowerV fuel env args[2]!
        | c => iteVal c (← lowerV fuel env args[1]!) (← lowerV fuel env args[2]!)
    | .eq =>
        return .s (← Smt.eqT (← lowerS fuel env args[0]!) (← lowerS fuel env args[1]!))
    | .le =>
        return .s (← Smt.le (← lowerS fuel env args[0]!) (← lowerS fuel env args[1]!))
    | .add =>
        return .s (← Smt.addT (← lowerS fuel env args[0]!) (← lowerS fuel env args[1]!))
    | .sub =>
        return .s (← Smt.subT (← lowerS fuel env args[0]!) (← lowerS fuel env args[1]!))
    | .mul2 => return .s (← Smt.doubleT (← lowerS fuel env args[0]!))
    | .min =>
        return .s (← Smt.minT (← lowerS fuel env args[0]!) (← lowerS fuel env args[1]!))
    | .max =>
        return .s (← Smt.maxT (← lowerS fuel env args[0]!) (← lowerS fuel env args[1]!))
    | .count => return .s (← Smt.countT (← args.mapM (lowerS fuel env)))
    | .select => selectAt fuel (← lowerA fuel env args[0]!) (← lowerS fuel env args[1]!)
    | .store | .lam | .scan =>
        return .a (← intern (.node id (node.bvs.map fun b => env.getD b (.int 0))))
    | .fold kind => lowerFold fuel env node kind
  termination_by structural fuel

  /-- The lowered index of a `store`, with its environment and node. -/
  def storeAt (fuel : Nat) (av : Nat) : LM (Option (Tm × BEnv × Node)) := do
    let fuel + 1 := fuel | exhausted none
    let .node id ev ← avOf av | return none
    let node := (← read).nodes[id]!
    unless node.op == .store do
      return none
    let env := bindEnv node.bvs ev
    return some (← Smt.norm (← lowerS fuel env node.args[1]!), env, node)
  termination_by structural fuel

  /-- A read at `i`: a case split over the indices in the interval of `i`. -/
  def selectAt (fuel : Nat) (av : Nat) (i : Tm) : LM Val := do
    let fuel + 1 := fuel | exhausted (.s (.int 0))
    match ← Smt.norm i with
    | .int k => cell fuel av k
    | i =>
        -- Read over write when the store index is `i` plus a known offset.
        let (bi, oi) ← Smt.offsetOf i
        let mut av := av
        for _ in [0:(← read).nodes.size] do
          let some (j, env, node) ← storeAt fuel av | break
          let (bj, oj) ← Smt.offsetOf j
          if bi != bj then break
          if oi == oj then return ← lowerV fuel env node.args[2]!
          av ← lowerA fuel env node.args[0]!
        let (some lo, some hi) ← Smt.range i
        | do
          Smt.unsupported "a read over an unbounded index"
          return ← defaultVal (← avSrt av).elem
        if hi < lo then return ← defaultVal (← avSrt av).elem
        if hi - lo + 1 > SPLIT_LIMIT then
          Smt.unsupported s!"a read over [{lo}, {hi}]"
          return ← defaultVal (← avSrt av).elem
        -- The highest index is the default; earlier ones are tested in turn.
        let mut acc : Option Val := none
        for offset in [0:(hi - lo + 1).toNat] do
          let k := hi - offset
          let v ← cell fuel av k
          acc ←
            match acc with
            | none => pure (some v)
            | some rest => some <$> iteVal (← Smt.eqK i k) v rest
        match acc with
        | some v => return v
        | none => defaultVal (← avSrt av).elem
  termination_by structural fuel

  def cell (fuel : Nat) (av : Nat) (k : Int) : LM Val := do
    let fuel + 1 := fuel | exhausted (.s (.int 0))
    if let some v := (← get).cells[(av, k)]? then return v
    let v ← cellRaw fuel av k
    modify fun s => { s with cells := s.cells.insert (av, k) v }
    return v
  termination_by structural fuel

  /-- Skips stores whose index cannot be `k`. -/
  def skipStores (fuel : Nat) (av : Nat) (k : Int) : LM Nat := do
    let fuel + 1 := fuel | exhausted av
    let nodes := (← read).nodes
    let mut cur := av
    for _ in [0:nodes.size] do
      if cur != av && (← get).cells.contains (cur, k) then break
      let .node id ev ← avOf cur | break
      let node := nodes[id]!
      unless node.op == .store do
        break
      let env := bindEnv node.bvs ev
      let (lo, hi) ← Smt.range (← lowerS fuel env node.args[1]!)
      unless lo.any (k < ·) || hi.any (· < k) do
        break
      cur ← lowerA fuel env node.args[0]!
    return cur
  termination_by structural fuel

  def cellRaw (fuel : Nat) (av : Nat) (k : Int) : LM Val := do
    let fuel + 1 := fuel | exhausted (.s (.int 0))
    let skipped ← skipStores fuel av k
    if skipped != av then return ← cell fuel skipped k
    match ← avOf av with
    | .ite c a b => iteVal c (← cell fuel a k) (← cell fuel b k)
    | .zero srt => defaultVal srt.elem
    | .base id path => baseCell id path k
    | .node id ev =>
        let node := (← read).nodes[id]!
        let args := node.args
        let env := bindEnv node.bvs ev
        match node.op with
        | .store =>
            let j ← Smt.norm (← lowerS fuel env args[1]!)
            let v ← lowerV fuel env args[2]!
            if j == .int k then return v
            -- Earlier stores at the same index are shadowed whenever `j != k`.
            let mut rest ← lowerA fuel env args[0]!
            for _ in [0:(← read).nodes.size] do
              let some (j', env', node') ← storeAt fuel rest | break
              if j' != j then break
              rest ← lowerA fuel env' node'.args[0]!
            iteVal (← Smt.eqK j k) v (← cell fuel rest k)
        | .lam => lowerV fuel (env.insert (bvarId args[0]!) (.int k)) args[1]!
        | .scan =>
            if k <= 0 then return ← lowerV fuel env args[2]!
            advanceScan fuel av env node k
            if let some v := (← get).cells[(av, k)]? then return v
            Smt.unsupported "a scan cell"
            defaultVal node.srt.elem
        | _ => defaultVal node.srt.elem
  termination_by structural fuel

  def scanStep (fuel : Nat) (env : BEnv) (node : Node) (k prev : Tm) : LM Val := do
    let fuel + 1 := fuel | exhausted (.s (.int 0))
    lowerV fuel ((env.insert (bvarId node.args[0]!) k).insert (bvarId node.args[1]!) prev)
      node.args[3]!
  termination_by structural fuel

  /-- Cell `k` of scan `av`, which is already computed. -/
  def scanValue (fuel : Nat) (av : Nat) (env : BEnv) (node : Node) (k : Int) : LM Tm := do
    let fuel + 1 := fuel | exhausted (.int 0)
    let .s t ← if k <= 0 then lowerV fuel env node.args[2]! else cell fuel av k
    |
      Smt.unsupported "a scan over arrays"
      return .int 0
    return t
  termination_by structural fuel

  def advanceScan (fuel : Nat) (av : Nat) (env : BEnv) (node : Node) (k : Int)
      : LM Unit := do
    let fuel + 1 := fuel | exhausted ()
    let top := (← get).scans.getD av 0
    if k <= top then return
    if k - top > SPLIT_LIMIT then
      Smt.unsupported s!"a scan over [{top + 1}, {k}]"
      return
    for offset in [0:(k - top).toNat] do
      let idx := top + 1 + offset
      let v ← scanStep fuel env node (.int idx) (← scanValue fuel av env node (idx - 1))
      modify fun s => { s with cells := s.cells.insert (av, idx) v }
      setTop av idx
  termination_by structural fuel

  def lowerFold (fuel : Nat) (env : BEnv) (node : Node) (kind : FoldKind) : LM Val := do
    let fuel + 1 := fuel | exhausted (.s (.int 0))
    let args := node.args
    let kb := bvarId args[0]!
    -- The largest index satisfying a condition is the last one.
    let maxIndex := kind == .max && args[4]! == args[0]!
    let kind := if maxIndex then .last else kind
    let lo ← Smt.norm (← lowerS fuel env args[1]!)
    let hi ← Smt.norm (← lowerS fuel env args[2]!)
    let (some first, _) ← Smt.range lo
    | do
      Smt.unsupported "a fold with an unbounded lower bound"
      return ← defaultVal node.srt
    let (_, some top) ← Smt.range hi
    | do
      Smt.unsupported "a fold with an unbounded upper bound"
      return ← defaultVal node.srt
    let count := if top < first then 0 else top - first + 1
    if count > SPLIT_LIMIT then
      Smt.unsupported s!"a fold over [{first}, {top}]"
      return ← defaultVal node.srt
    let guard (k : Int) : LM Tm := do
      Smt.norm (← Smt.andL [← Smt.le lo (.int k), ← Smt.le (.int k) hi])
    let cond (k : Int) : LM Tm := do
      Smt.norm (← lowerS fuel (env.insert kb (.int k)) args[3]!)
    let value (k : Int) : LM Val := lowerV fuel (env.insert kb (.int k)) args[4]!
    let down := kind == .last
    let mut acc : Tm ←
      if kind == .max || kind == .sum then lowerS fuel env args[5]! else pure (.int 0)
    let mut parts : Array Tm := #[]
    let mut picks : Array (Tm × Val) := #[]
    let mut tail : Option Val := none
    let mut early : Option Val := none
    for offset in [0:count.toNat] do
      let k := if down then top - offset else first + offset
      let g ← guard k
      if g == .bool false then continue
      let c ← cond k
      modify fun s => { s with points := s.points + 1 }
      let gc ←
        if kind == .all then
          Smt.norm (← Smt.impliesT g c)
        else
          Smt.norm (← Smt.andL [g, c])
      match kind with
      | .any =>
          if gc == .bool true then
            early := some (.s gc)
            break
          parts := parts.push gc
      | .all =>
          if gc == .bool false then
            early := some (.s gc)
            break
          parts := parts.push gc
      | .max | .sum =>
          if gc == .bool false then continue
          match ← value k with
          | .s v =>
              if kind == .max then
                acc ← Smt.iteT gc (← Smt.maxT acc v) acc
              else
                acc ← Smt.addT acc (← Smt.iteT gc v (.int 0))
          | .a _ =>
              early := some (← defaultVal node.srt)
              break
      | .last | .first =>
          -- Collect from the winning end until a literal hit.
          if gc == .bool false then continue
          if gc == .bool true then
            tail := some (← value k)
            break
          picks := picks.push (gc, ← value k)
    if let some v := early then return v
    match kind with
    | .any => return .s (← Smt.orL parts.toList)
    | .all => return .s (← Smt.andL parts.toList)
    | .max | .sum => return .s acc
    | .last | .first =>
        let mut result ←
          match tail with
          | some v => pure v
          | none => lowerV fuel env args[5]!
        for (gc, v) in picks.reverse do
          result ← iteVal gc v result
        if maxIndex then
          let .s last := result | return result
          return .s (← Smt.maxT (← lowerS fuel env args[5]!) last)
        return result
  termination_by structural fuel
end

end Fuel

/-- How deeply the lowering of a term may nest; far more than a trace needs. -/
def LOWER_FUEL : Nat := 100000

/-- Lowers scalar `t` under `env`. -/
def lowerS (env : BEnv) (t : Tm) : LM Tm :=
  Fuel.lowerS LOWER_FUEL env t

def lowerCmd (cmd : Cmd) : LM Unit := do
  match cmd with
  | .instr i =>
      modifyThe Smt.Enc
        fun enc => { enc with instruction := i, out := enc.out.push s!"; instr {i}" }
  | .require t description => Smt.require (← lowerS {} t) description
  modify fun s => { s with bound := {} }

/-- Runs a lowering step on `ir` from the given states. -/
def runLM (ir : Ir) (act : LM Unit) (ls : LState) (enc : Smt.Enc) : LState × Smt.Enc :=
  let ((_, ls), enc) := ((act.run ir).run ls).run enc
  (ls, enc)

/-- Lower `ir` into `enc`. -/
def lower (ir : Ir) (enc : Smt.Enc) : LState × Smt.Enc :=
  Id.run do
    let mut ls : LState := {}
    let mut enc := { enc with unsupported := enc.unsupported <|> ir.unsupported }
    for cmd in ir.cmds do
      if enc.falsified.isSome || enc.unsupported.isSome then break
      (ls, enc) := runLM ir (lowerCmd cmd) ls enc
    return (ls, enc)

end Consensus.MidTrace.Gen
