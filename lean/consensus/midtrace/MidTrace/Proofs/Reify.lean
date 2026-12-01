module

-- Copyright (c) Microsoft Corporation. All rights reserved.
-- Licensed under the Apache 2.0 License.

public import MidTrace.Encoder.Reify
public import MidTrace.Encoder.Denotation

-- Core does not export the sharing identity or a permutation theorem for quicksort.
import all Init.ShareCommon
import all Init.Data.Array.QSort.Basic

@[expose] public section

/-!
# Reifying well-scoped pure terms

`TmValid` fixes a canonical memo key and checks each operand in its construction context.
A shared term can be reused deeper in the tree if the types of its live slots are preserved.
`DagSpec` gives the lowering-side judgments for the Pure-AST DAG, using `Gen.Value`.
The allocation invariant records the prefix in which a node was built. This supplies
its backward edges, exact free-variable summary, and reverse lookup for binder IDs.
The semantic induction relates lexical slots to those IDs under arbitrary environments.
-/

namespace Consensus.MidTrace.Gen

def Value.hasSort : Srt → Value → Prop
  | .bool, .bool _ | .int, .int _ => True
  | .arr elem, .arr f => ∀ k : Int, (f k).hasSort elem
  | _, _ => False

def Value.inBounds (lo hi : Option Int) : Value → Prop
  | .bool b =>
      let v : Int := if b then 1 else 0
      lo.all (· ≤ v) = true ∧ hi.all (v ≤ ·) = true
  | .int v => lo.all (· ≤ v) = true ∧ hi.all (v ≤ ·) = true
  | .arr f => ∀ k : Int, (f k).inBounds lo hi

end Consensus.MidTrace.Gen

namespace Consensus.MidTrace.Proofs.Reify

open Gen

def leafSort : Srt → Srt
  | .arr elem => leafSort elem
  | s => s

def BoolBounds (s : Srt) (lo hi : Option Int) : Prop :=
  leafSort s = .bool → lo.all (· ≤ 0) ∧ hi.all (1 ≤ ·)

def InputValid (op : Op) (s : Srt) : Prop :=
  (∃ lo hi,
    op = .var lo hi
    ∧ (s = .bool ∨ s = .int)
    ∧ BoolBounds s lo hi
    ∧ ∃ v, Value.hasSort s v ∧ v.inBounds lo hi)
  ∨ (∃ lo hi,
      op = .arrVar lo hi
      ∧ (∃ e, s = .arr e)
      ∧ BoolBounds s lo hi
      ∧ ∃ v, Value.hasSort s v ∧ v.inBounds lo hi)

def Signature (op : Op) (s : Srt) (sorts : List Srt) : Prop :=
  match op with
  | .var .. | .arrVar .. | .bvar | .lam | .scan | .fold _ => False
  | .zero r => s = r ∧ sorts = []
  | .not => s = .bool ∧ sorts = [.bool]
  | .and | .or => s = .bool ∧ ∀ t ∈ sorts, t = .bool
  | .ite => sorts = [.bool, s, s]
  | .eq => s = .bool ∧ (sorts = [.bool, .bool] ∨ sorts = [.int, .int])
  | .le => s = .bool ∧ sorts = [.int, .int]
  | .add | .sub | .min | .max => s = .int ∧ sorts = [.int, .int]
  | .mul2 => s = .int ∧ sorts = [.int]
  | .count => s = .int ∧ ∀ t ∈ sorts, t = .bool
  | .select => sorts = [.arr s, .int]
  | .store => ∃ e, s = .arr e ∧ sorts = [.arr e, .int, e]

def FoldSignature (kind : FoldKind) (s v d : Srt) : Prop :=
  match kind with
  | .first | .last => v = s ∧ d = s
  | .sum | .max => s = .int ∧ v = .int ∧ d = .int
  | .any | .all => s = .bool

abbrev SortEnv := Nat → Option Srt

def bindSort (env : SortEnv) (level : Nat) (s : Srt) : SortEnv :=
  fun i => if i = level then some s else env i

def terms : Args → List Tm
  | .nil => []
  | .cons t ts => t :: terms ts

def calcDigest (op : Op) (s : Srt) (xs : Args) : UInt64 :=
  (terms xs).foldl (fun h a => mixHash h (hash a)) (hash (op, s))

/-- Binder declarations and their bodies see the freshly allocated lexical slots.
Range endpoints, defaults, and scan initializers see only the enclosing slots. -/
def underBinder (op : Op) (i : Nat) : Bool :=
  match op with
  | .lam => true
  | .scan => i < 2 || i == 3
  | .fold _ => i == 0 || i == 3 || i == 4
  | _ => false

def childCtx (op : Op) (s : Srt) (env : SortEnv) (d i : Nat) : SortEnv × Nat :=
  if !underBinder op i then
    (env, d)
  else if op = .scan then
    (bindSort (bindSort env d .int) (d + 1) s.elem, d + 2)
  else
    (bindSort env d .int, d + 1)

def Shape (env : SortEnv) (d : Nat) (op : Op) (s : Srt) (xs : Args) : Prop :=
  match op with
  | .bvar =>
      ∃ k : Nat,
        k < d ∧ env k = some s ∧ xs = .cons (.int k) (.cons (.bool (s == .bool)) .nil)
  | .lam => ∃ e body, s = .arr e ∧ terms xs = [boundVar d .int, body] ∧ body.sort = e
  | .scan =>
      ∃ e init step,
        s = .arr e
        ∧ terms xs = [boundVar d .int, boundVar (d + 1) e, init, step]
        ∧ init.sort = e
        ∧ step.sort = e
  | .fold kind =>
      ∃ lo hi cond val dflt,
        terms xs = [boundVar d .int, lo, hi, cond, val, dflt]
        ∧ lo.sort = .int
        ∧ hi.sort = .int
        ∧ cond.sort = .bool
        ∧ FoldSignature kind s val.sort dflt.sort
  | op => Signature op s ((terms xs).map Tm.sort)

/-- Validity at a use site. Weakening does not change the digest fixed at construction. -/
inductive TmValid (inputs : Array (Op × Srt)) : SortEnv → Nat → Tm → Srt → Prop
  | int {benv : SortEnv} {depth : Nat} (k : Int) : TmValid inputs benv depth (.int k) .int
  | bool {benv : SortEnv} {depth : Nat} (b : Bool)
    : TmValid inputs benv depth (.bool b) .bool
  | ref {benv : SortEnv} {depth : Nat} {id : Nat} {s : Srt} (h : id < inputs.size)
    (hs : inputs[id].2 = s)
    : TmValid inputs benv depth (.ref id s) s
  | app {benv : SortEnv} {depth : Nat} {op : Op} {s : Srt} {xs : Args}
    (shape : Shape benv depth op s xs)
    (children
      : ∀ i t,
          (terms xs)[i]? = some t
          → let c := childCtx op s benv depth i
            TmValid inputs c.1 c.2 t t.sort)
    : TmValid inputs benv depth (.app (calcDigest op s xs) op s xs) s
  /-- Reuse an existing term beneath new binders without renaming its internal slots. -/
  | weaken {benv benv' : SortEnv} {depth depth' : Nat} {t : Tm} {s : Srt}
    (h : TmValid inputs benv depth t s) (hd : depth ≤ depth')
    (hb : ∀ l r, l < depth → benv l = some r → benv' l = some r)
    : TmValid inputs benv' depth' t s

@[simp]
theorem terms_foldr (ts : Array Tm) : terms (ts.foldr Args.cons .nil) = ts.toList := by
  rw [← Array.foldr_toList]
  induction ts.toList with
  | nil => rfl
  | cons _ _ ih => exact congrArg (_ :: ·) ih

/-- `Tm.make` computes precisely the digest required by validity, for any operand array. -/
theorem make_canonical (op : Op) (s : Srt) (ts : Array Tm)
    : let xs := ts.foldr Args.cons .nil
      Tm.make op s ts = .app (calcDigest op s xs) op s xs := by
  simp [Tm.make, calcDigest, Array.foldl_toList]

/-- A reference to a lexical slot uses exactly the memo key installed by its declaration. -/
theorem TmValid.bvar {ins : Array (Op × Srt)} {env : SortEnv} {depth k : Nat} {s : Srt}
    (below : k < depth) (bound : env k = some s)
    : TmValid ins env depth (boundVar k s) s := by
  unfold boundVar
  rw [make_canonical]
  refine .app ⟨k, below, bound, rfl⟩ ?_
  intro i t hi
  cases i with
  | zero => cases hi; exact .int _
  | succ i =>
      cases i with
      | zero => cases hi; exact .bool _
      | succ i => contradiction

def ProgramValid (p : Program) : Prop :=
  (∀ i (h : i < p.inputs.size), InputValid p.inputs[i].1 p.inputs[i].2)
  ∧ (∀ t why, .require t why ∈ p.cmds.toList → TmValid p.inputs (fun _ => none) 0 t .bool)

def ProgramModels (p : Program) (σ : Assignment) : Prop :=
  (∀ i (h : i < p.inputs.size),
    match p.inputs[i].1 with
    | .var lo hi | .arrVar lo hi => (σ i).hasSort p.inputs[i].2 ∧ (σ i).inBounds lo hi
    | _ => True)
  ∧ (∀ t why, .require t why ∈ p.cmds.toList → t.eval σ (fun _ => .int 0) = .bool true)

/-! ## The lowering contract -/

namespace DagSpec

open Dag (Node Ir bvarId)

def TmBelow (bound : Nat) : Smt.Tm → Prop
  | .ref id => id < bound
  | _ => True

/-- The Pure-AST DAG has no `cons` field: interning is local to `Pool.memo`. -/
def DagIrWF (ir : Ir) : Prop :=
  ∀ (id : Nat) (h : id < ir.nodes.size), ∀ arg ∈ ir.nodes[id].args.toList, TmBelow id arg

def tmSort (ir : Ir) : Smt.Tm → Option Srt
  | .bool _ => some .bool
  | .int _ => some .int
  | .ref id => ir.nodes[id]?.map Node.srt

def tmBvs (ir : Ir) : Smt.Tm → Array Nat
  | .ref id => (ir.nodes[id]?.map Node.bvs).getD #[]
  | _ => #[]

def IsBinder (ir : Ir) (srt : Srt) : Smt.Tm → Prop
  | .ref id => ∃ h : id < ir.nodes.size, ir.nodes[id].op = .bvar ∧ ir.nodes[id].srt = srt
  | _ => False

def NodeTyped (ir : Ir) (node : Node) : Prop :=
  let sig := fun sorts : List Srt => node.args.toList.map (tmSort ir) = sorts.map some
  let args := node.args
  let s := node.srt
  match node.op with
  | .var lo hi =>
      (s = .bool ∨ s = .int) ∧ sig [] ∧ node.bvs = #[] ∧ BoolBounds s lo hi
  | .arrVar lo hi => (∃ e, s = .arr e) ∧ sig [] ∧ BoolBounds s lo hi
  | .zero r => s = r ∧ sig []
  | .bvar => ∃ level : Nat, args = #[.int level, .bool (s == .bool)]
  | .not => s = .bool ∧ sig [.bool]
  | .and | .or => s = .bool ∧ ∀ t ∈ args.toList, tmSort ir t = some .bool
  | .ite => sig [.bool, s, s]
  | .eq => s = .bool ∧ (sig [.bool, .bool] ∨ sig [.int, .int])
  | .le => s = .bool ∧ sig [.int, .int]
  | .add | .sub | .min | .max => s = .int ∧ sig [.int, .int]
  | .mul2 => s = .int ∧ sig [.int]
  | .count => s = .int ∧ ∀ t ∈ args.toList, tmSort ir t = some .bool
  | .select => sig [.arr s, .int]
  | .store => ∃ e, s = .arr e ∧ sig [.arr e, .int, e]
  | .lam => ∃ e, s = .arr e ∧ sig [.int, e] ∧ IsBinder ir .int args[0]!
  | .scan =>
      ∃ e,
        s = .arr e
        ∧ sig [.int, e, e, e]
        ∧ IsBinder ir .int args[0]!
        ∧ IsBinder ir e args[1]!
        ∧ args[0]! ≠ args[1]!
  | .fold kind =>
      IsBinder ir .int args[0]!
      ∧ match kind with
        | .first | .last => sig [.int, .int, .int, .bool, s, s]
        | .sum | .max => s = .int ∧ sig [.int, .int, .int, .bool, .int, .int]
        | .any | .all => s = .bool ∧ ∃ v d, sig [.int, .int, .int, .bool, v, d]

def operandScope (node : Node) (i : Nat) : Option (List Nat) :=
  match node.op with
  | .bvar => none
  | .lam => if i = 0 then none else some [bvarId node.args[0]!]
  | .scan =>
      if i < 2 then
        none
      else if i = 3 then
        some [bvarId node.args[0]!, bvarId node.args[1]!]
      else
        some []
  | .fold _ =>
      if i = 0 then
        none
      else if i = 3 ∨ i = 4 then
        some [bvarId node.args[0]!]
      else
        some []
  | _ => some []

structure DagIrTyped (ir : Ir) : Prop where
  typed : ∀ id (h : id < ir.nodes.size), NodeTyped ir ir.nodes[id]
  bvar
    : ∀ id (h : id < ir.nodes.size),
        ir.nodes[id].op = .bvar → id ∈ ir.nodes[id].bvs.toList
  captures
    : ∀ id (h : id < ir.nodes.size) i (hi : i < ir.nodes[id].args.size) bound,
        operandScope ir.nodes[id] i = some bound
        → ∀ b ∈ (tmBvs ir ir.nodes[id].args[i]).toList,
            b ∉ bound → b ∈ ir.nodes[id].bvs.toList
  requires
    : ∀ t d,
        .require t d ∈ ir.cmds.toList
        → TmBelow ir.nodes.size t ∧ tmBvs ir t = #[] ∧ tmSort ir t = some .bool

def DagIrBoundsNonempty (ir : Ir) : Prop :=
  ∀ id (h : id < ir.nodes.size),
    match ir.nodes[id].op with
    | .var lo hi | .arrVar lo hi =>
        ∃ v : Value, v.hasSort ir.nodes[id].srt ∧ v.inBounds lo hi
    | _ => True

def tmAge : Smt.Tm → Nat
  | .ref id => id + 1
  | _ => 0

def evalScan (init : Value) (step : Int → Value → Value) (k : Int) : Value :=
  if k ≤ 0 then
    init
  else
    let rec go (n : Nat) : Value :=
      match n with
      | 0 => init
      | m + 1 => step (Int.ofNat (m + 1)) (go m)
    go k.toNat

def evalFold (kind : FoldKind) (lo hi : Int) (cond : Int → Bool) (val : Int → Value)
    (dflt : Value)
    : Value :=
  if hi < lo then
    match kind with
    | .any => .bool false
    | .all => .bool true
    | _ => dflt
  else
    let ks : List Int :=
      (List.range (hi - lo + 1).toNat).map fun off => lo + Int.ofNat off
    match kind with
    | .any => .bool (ks.any cond)
    | .all => .bool (ks.all cond)
    | .first =>
        match ks.find? cond with
        | some k => val k
        | none => dflt
    | .last =>
        match ks.reverse.find? cond with
        | some k => val k
        | none => dflt
    | .sum =>
        .int (ks.foldl (fun acc k => if cond k then acc + (val k).i else acc) dflt.i)
    | .max =>
        .int (ks.foldl (fun acc k => if cond k then max acc (val k).i else acc) dflt.i)

def evalOp (σ benv : Assignment) (id : Nat) (node : Node)
    (evWith : Assignment → Smt.Tm → Value)
    : Value :=
  let ev := evWith benv
  match node.op with
  | .var .. | .arrVar .. => σ id
  | .zero srt => Value.zero srt
  | .bvar => benv id
  | .not => .bool (!(ev (node.args.getD 0 (.bool false))).b)
  | .and =>
      .bool
        ((List.range node.args.size).all fun i => (ev (node.args.getD i (.bool true))).b)
  | .or =>
      .bool
        ((List.range node.args.size).any fun i => (ev (node.args.getD i (.bool false))).b)
  | .ite =>
      if (ev (node.args.getD 0 (.bool false))).b then
        ev (node.args.getD 1 (.int 0))
      else
        ev (node.args.getD 2 (.int 0))
  | .eq =>
      .bool
        (Value.eqScalar (ev (node.args.getD 0 (.int 0))) (ev (node.args.getD 1 (.int 0))))
  | .le =>
      .bool
        (decide ((ev (node.args.getD 0 (.int 0))).i ≤ (ev (node.args.getD 1 (.int 0))).i))
  | .add => .int ((ev (node.args.getD 0 (.int 0))).i + (ev (node.args.getD 1 (.int 0))).i)
  | .sub => .int ((ev (node.args.getD 0 (.int 0))).i - (ev (node.args.getD 1 (.int 0))).i)
  | .mul2 => .int (2 * (ev (node.args.getD 0 (.int 0))).i)
  | .min =>
      .int (min (ev (node.args.getD 0 (.int 0))).i (ev (node.args.getD 1 (.int 0))).i)
  | .max =>
      .int (max (ev (node.args.getD 0 (.int 0))).i (ev (node.args.getD 1 (.int 0))).i)
  | .count =>
      .int
        ((List.range node.args.size).foldl
          (fun acc i => if (ev (node.args.getD i (.bool false))).b then acc + 1 else acc)
          0)
  | .select => (ev (node.args.getD 0 (.int 0))).atIdx (ev (node.args.getD 1 (.int 0))).i
  | .store =>
      let base := ev (node.args.getD 0 (.int 0))
      let idx := (ev (node.args.getD 1 (.int 0))).i
      let val := ev (node.args.getD 2 (.int 0))
      .arr fun k => if k == idx then val else base.atIdx k
  | .lam =>
      let kb := bvarId (node.args.getD 0 (.int 0))
      let body := node.args.getD 1 (.int 0)
      .arr fun k => evWith (fun b => if b == kb then .int k else benv b) body
  | .scan =>
      let kb := bvarId (node.args.getD 0 (.int 0))
      let accb := bvarId (node.args.getD 1 (.int 0))
      let init := ev (node.args.getD 2 (.int 0))
      let stepArg := node.args.getD 3 (.int 0)
      .arr
        fun k =>
          evalScan init
            (fun i prev =>
              evWith
                (fun b => if b == accb then prev else if b == kb then .int i else benv b)
                stepArg)
            k
  | .fold kind =>
      let kb := bvarId (node.args.getD 0 (.int 0))
      let lo := (ev (node.args.getD 1 (.int 0))).i
      let hi := (ev (node.args.getD 2 (.int 0))).i
      let condArg := node.args.getD 3 (.bool false)
      let valArg := node.args.getD 4 (.int 0)
      let dflt := ev (node.args.getD 5 (.int 0))
      evalFold kind lo hi
        (fun k => (evWith (fun b => if b == kb then .int k else benv b) condArg).b)
        (fun k => evWith (fun b => if b == kb then .int k else benv b) valArg) dflt

def dagEvalTm (ir : Ir) (σ benv : Assignment) (t : Smt.Tm) : Value :=
  match t with
  | .bool b => .bool b
  | .int v => .int v
  | .ref id =>
      match ir.nodes[id]? with
      | none => .int 0
      | some node =>
          evalOp σ benv id node
            fun benv' arg =>
              if _ : tmAge arg ≤ id then dagEvalTm ir σ benv' arg else .int 0
termination_by tmAge t
decreasing_by exact Nat.lt_succ_of_le ‹_›

def DagIrModels (ir : Ir) (σ : Assignment) : Prop :=
  (∀ id (h : id < ir.nodes.size),
    match ir.nodes[id].op with
    | .var lo hi | .arrVar lo hi =>
        (σ id).hasSort ir.nodes[id].srt ∧ (σ id).inBounds lo hi
    | _ => True)
  ∧ (∀ cmd ∈ ir.cmds.toList,
      match cmd with
      | .instr _ => True
      | .require t _ => dagEvalTm ir σ (fun _ => .int 0) t = .bool true)

end DagSpec

export DagSpec (DagIrWF DagIrTyped DagIrBoundsNonempty dagEvalTm DagIrModels)

open DagSpec

/-! ## Allocation and command order -/

abbrev Nodes := Array Dag.Node

/- Every constructor and its ordered operands are preserved. Digest, instruction
number, and free-variable summaries are not part of the mathematical expression. -/
mutual
  def Matches (ns : Nodes) : Tm → Smt.Tm → Prop
    | .int k, a => a = .int k
    | .bool b, a => a = .bool b
    | .ref i _, a => a = .ref i
    | .app _ op s xs, .ref i =>
        ∃ n, ns[i]? = some n ∧ n.op = op ∧ n.srt = s ∧ MatchesArgs ns xs n.args.toList
    | .app .., _ => False

  def MatchesArgs (ns : Nodes) : Args → List Smt.Tm → Prop
    | .nil, as => as = []
    | .cons x xs, a :: as => Matches ns x a ∧ MatchesArgs ns xs as
    | .cons .., [] => False
end

def Extends (ns ms : Nodes) :=
  ∀ (i : Nat) (n : Dag.Node), ns[i]? = some n → ms[i]? = some n

theorem Extends.refl (ns : Nodes) : Extends ns ns := fun _ _ h => h

theorem Extends.trans {ns ms qs : Nodes} (h : Extends ns ms) (h' : Extends ms qs)
    : Extends ns qs :=
  fun i n w => h' i n (h i n w)

theorem Extends.push (ns : Nodes) (n : Dag.Node) : Extends ns (ns.push n) := by
  intro i x h
  have hi : i < ns.size := by
    by_cases b : i < ns.size
    · exact b
    · simp [getElem?_neg ns i b] at h
  simpa [Array.getElem?_push, hi, Nat.ne_of_lt hi] using h

mutual
  theorem weaken {ns ms : Nodes} (h : Extends ns ms) (t : Tm) (a : Smt.Tm)
      : Matches ns t a → Matches ms t a := by
    cases t with
    | int | bool | ref => exact id
    | app _ _ _ xs =>
        cases a with
        | bool | int => exact id
        | ref i =>
            intro ⟨n, hn, ho, hs, ha⟩
            exact ⟨n, h i n hn, ho, hs, weakenArgs h xs _ ha⟩

  theorem weakenArgs {ns ms : Nodes} (h : Extends ns ms) (xs : Args) (as : List Smt.Tm)
      : MatchesArgs ns xs as → MatchesArgs ms xs as := by
    cases xs with
    | nil => exact id
    | cons t ts =>
        cases as with
        | nil => exact id
        | cons a as => exact fun ⟨w, ws⟩ => ⟨weaken h t a w, weakenArgs h ts as ws⟩
end

def Good (p : Pool) := ∀ t a, p.memo[t]? = some a → Matches p.ir.nodes t a

theorem record_good (p : Pool) (t : Tm) (n : Dag.Node) (h : Good p)
    (w : Matches (p.ir.nodes.push n) t (.ref p.ir.nodes.size))
    : Good (p.record t n) := by
  intro x a hx
  simp only [Pool.record, Std.HashMap.getElem?_insert] at hx
  split at hx
  · rename_i he
    have := eq_of_beq he
    subst x
    cases hx
    exact w
  · exact weaken (Extends.push _ _) x a (h x a hx)

mutual
  /-- All memo hits and all freshly interned nodes represent their full source expression. -/
  theorem compile_correct (p : Pool) (t : Tm) (ok : Good p)
      : let (a, q) := compile p t
        Extends p.ir.nodes q.ir.nodes ∧ Good q ∧ Matches q.ir.nodes t a := by
    cases t with
    | int | bool | ref => exact ⟨Extends.refl _, ok, rfl⟩
    | app h op s xs =>
        simp only [compile]
        split
        · rename_i a ha
          exact ⟨Extends.refl _, ok, ok _ a ha⟩
        · obtain ⟨ext, good, args⟩ := compileArgs_correct p xs ok
          generalize hq : compileArgs p xs = z at *
          obtain ⟨as, q⟩ := z
          let n := nodeFor q.ir op s as.toArray
          have w
              : Matches (q.ir.nodes.push n) (.app h op s xs) (.ref q.ir.nodes.size) := by
            refine ⟨n, by simp, rfl, rfl, ?_⟩
            simpa [n, nodeFor] using weakenArgs (Extends.push _ n) xs as args
          exact ⟨ext.trans (Extends.push _ n), record_good q _ n good w, w⟩

  theorem compileArgs_correct (p : Pool) (xs : Args) (ok : Good p)
      : let (as, q) := compileArgs p xs
        Extends p.ir.nodes q.ir.nodes ∧ Good q ∧ MatchesArgs q.ir.nodes xs as := by
    cases xs with
    | nil => exact ⟨Extends.refl _, ok, rfl⟩
    | cons x xs =>
        obtain ⟨ext, good, head⟩ := compile_correct p x ok
        simp only [compileArgs]
        generalize hq : compile p x = z at *
        obtain ⟨a, q⟩ := z
        obtain ⟨ext', good', tail⟩ := compileArgs_correct q xs good
        generalize hr : compileArgs q xs = z at *
        obtain ⟨as, r⟩ := z
        exact ⟨ext.trans ext', good', weaken ext' x a head, tail⟩
end

mutual
  theorem compile_keeps_cmds (p : Pool) (t : Tm)
      : (compile p t).2.ir.cmds = p.ir.cmds := by
    cases t with
    | int | bool | ref => rfl
    | app h op s xs =>
        simp only [compile]
        split
        · rfl
        · exact compileArgs_keeps_cmds p xs

  theorem compileArgs_keeps_cmds (p : Pool) (xs : Args)
      : (compileArgs p xs).2.ir.cmds = p.ir.cmds := by
    cases xs with
    | nil => rfl
    | cons t ts =>
        exact (compileArgs_keeps_cmds (compile p t).2 ts).trans (compile_keeps_cmds p t)
end

inductive CommandMatches (ns : Nodes) : Command → Dag.Cmd → Prop
  | instr (i : Nat) : CommandMatches ns (.instr i) (.instr i)
  | require {t : Tm} {a : Smt.Tm} (why : String) (h : Matches ns t a)
    : CommandMatches ns (.require t why) (.require a why)

inductive Align (ns : Nodes) : List Command → List Dag.Cmd → Prop
  | nil : Align ns [] []
  | snoc {xs : List Command} {ys : List Dag.Cmd} {x : Command} {y : Dag.Cmd}
    (h : Align ns xs ys) (c : CommandMatches ns x y)
    : Align ns (xs ++ [x]) (ys ++ [y])

theorem Align.weaken {ns ms : Nodes} {xs : List Command} {ys : List Dag.Cmd}
    (h : Extends ns ms) (w : Align ns xs ys)
    : Align ms xs ys := by
  induction w with
  | nil => exact .nil
  | snoc _ c ih =>
      cases c with
      | instr => exact .snoc ih (.instr _)
      | require why hw => exact .snoc ih (.require why (Reify.weaken h _ _ hw))

theorem step_correct (p : Pool) (src : List Command) (h : Good p)
    (w : Align p.ir.nodes src p.ir.cmds.toList) (c : Command)
    : let q := compileCmd p c
      Good q ∧ Align q.ir.nodes (src ++ [c]) q.ir.cmds.toList := by
  cases c with
  | instr i => exact ⟨h, by simpa [compileCmd, emit] using w.snoc (.instr i)⟩
  | require t why =>
      have ⟨ext, ok, term⟩ := compile_correct p t h
      have hc := compile_keeps_cmds p t
      simp only [compileCmd]
      generalize hg : compile p t = q at *
      obtain ⟨a, q⟩ := q
      change q.ir.cmds = p.ir.cmds at hc
      exact ⟨ok, by simpa [emit, hc] using (w.weaken ext).snoc (.require why term)⟩

theorem cmds_correct (p : Pool) (src more : List Command) (h : Good p)
    (w : Align p.ir.nodes src p.ir.cmds.toList)
    : let q := more.foldl compileCmd p
      Good q ∧ Align q.ir.nodes (src ++ more) q.ir.cmds.toList := by
  induction more generalizing p src with
  | nil => simpa using And.intro h w
  | cons c cs ih =>
      obtain ⟨h', w'⟩ := step_correct p src h w c
      simpa using ih (compileCmd p c) (src ++ [c]) h' w'

private theorem share_eq {α : Type} (x : α) : ShareCommon.shareCommon' x = x := rfl

/-- Every source command is present, in order, and with its complete argument
tree represented by the result DAG. This does not claim interval lowering sound. -/
theorem reify_correct (p : Program)
    : Align (reify p).nodes p.cmds.toList (reify p).cmds.toList := by
  have ok : Good (initPool p) := by simp [Good, initPool]
  have w := (cmds_correct (initPool p) [] p.cmds.toList ok .nil).2
  simpa [reify, share_eq] using w

private abbrev Inputs := Array (Op × Srt)
private abbrev Admissible (ins : Inputs) (t : Tm) := ∃ env d, TmValid ins env d t t.sort

private def binderArgs (k : Nat) (s : Srt) : Args :=
  .cons (.int k) (.cons (.bool (s == .bool)) .nil)

/-- The application rule in its original lexical context, before any weakening. -/
private structure AppRule (ins : Inputs) (env : SortEnv) (d : Nat) (h : UInt64)
    (op : Op) (s : Srt) (xs : Args)
    : Prop where
  canonical : h = calcDigest op s xs
  shape : Shape env d op s xs
  child
    : ∀ i t,
        (terms xs)[i]? = some t
        → let c := childCtx op s env d i
          TmValid ins c.1 c.2 t t.sort

private theorem construction {ins : Inputs} {env : SortEnv} {d : Nat} {t : Tm} {s : Srt}
    (v : TmValid ins env d t s)
    : match (generalizing := false) t with
      | .app h op r xs => ∃ b n, AppRule ins b n h op r xs
      | .ref i r => ∃ hi : i < ins.size, ins[i].2 = r
      | _ => True := by
  induction v with
  | int | bool => trivial
  | ref hi hs => exact ⟨hi, hs⟩
  | app shape child _ => exact ⟨_, _, rfl, shape, child⟩
  | weaken _ _ _ ih => exact ih

private theorem childrenValid {ins : Inputs} {env : SortEnv} {d : Nat} {op : Op} {s : Srt}
    {xs : Args} {h : UInt64} (v : AppRule ins env d h op s xs)
    : ∀ x ∈ terms xs, Admissible ins x := by
  intro x hx
  obtain ⟨i, hi⟩ := List.mem_iff_getElem?.mp hx
  exact ⟨_, _, v.child i x hi⟩

/-- The original allocation snapshot records both operand order and the exact free-variable
summary computed by `nodeFor`. Its prefix is immutable. Only binder keys need reverse lookup. -/
private structure Birth (ins : Inputs) (p : Pool) (id : Nat) (n : Dag.Node) : Type where
  old : Dag.Ir
  enough : ins.size ≤ old.nodes.size
  extendsOld : Extends old.nodes p.ir.nodes
  age : old.nodes.size = id
  env : SortEnv
  depth : Nat
  digest : UInt64
  op : Op
  sort : Srt
  xs : Args
  args : List Smt.Tm
  valid : AppRule ins env depth digest op sort xs
  operands : MatchesArgs old.nodes xs args
  made : n = nodeFor old op sort args.toArray
  interned
    : ∀ k,
        Tm.app digest op sort xs = boundVar k sort
        → p.memo[boundVar k sort]? = some (.ref id)

private structure PoolOK (ins : Inputs) (p : Pool) : Prop where
  good : Good p
  size : ins.size ≤ p.ir.nodes.size
  inputs : ∀ i (hi : i < ins.size), p.ir.nodes[i]? = some ⟨ins[i].1, #[], ins[i].2, #[]⟩
  births : ∀ i n, ins.size ≤ i → p.ir.nodes[i]? = some n → Nonempty (Birth ins p i n)

private theorem initOK (p : Program) : PoolOK p.inputs (initPool p) := by
  refine ⟨by simp [Good, initPool], by simp [initPool], ?_, ?_⟩
  · intro i hi
    simp [initPool, hi]
  · intro i n hi hn
    simp [initPool, getElem?_neg p.inputs i (Nat.not_lt.mpr hi)] at hn

private theorem recordOK {ins : Inputs} {p : Pool} (ok : PoolOK ins p) {h : UInt64}
    {op : Op} {s : Srt} {xs : Args} {as : List Smt.Tm}
    {env : SortEnv} {d : Nat} (v : AppRule ins env d h op s xs)
    (ma : MatchesArgs p.ir.nodes xs as)
    (fresh : ∀ k r, Tm.app h op s xs = boundVar k r → p.memo[boundVar k r]? = none)
    : PoolOK ins (p.record (.app h op s xs) (nodeFor p.ir op s as.toArray)) := by
  let n := nodeFor p.ir op s as.toArray
  let t := Tm.app h op s xs
  have ext := Extends.push p.ir.nodes n
  have w : Matches (p.ir.nodes.push n) t (.ref p.ir.nodes.size) :=
    ⟨n, by simp, rfl, rfl, by simpa [n, nodeFor] using weakenArgs ext xs as ma⟩
  refine ⟨
    record_good _ _ _ ok.good w,
    by simpa [Pool.record] using Nat.le_succ_of_le ok.size,
    fun i hi => ext _ _ (ok.inputs i hi),
    ?_
  ⟩
  intro i node hi hn
  change (p.ir.nodes.push n)[i]? = some node at hn
  rw [Array.getElem?_push] at hn
  split at hn
  · rename_i heq
    subst i
    cases hn
    refine ⟨⟨p.ir, ok.size, ext, rfl, env, d, h, op, s, xs, as, v, ma, rfl, ?_⟩⟩
    intro k heq
    simp [Pool.record, heq]
  · obtain ⟨b⟩ := ok.births i node hi hn
    refine ⟨{ b with extendsOld := b.extendsOld.trans ext, interned := ?_ }⟩
    intro k hk
    have hb := b.interned k hk
    have ne : Tm.app h op s xs ≠ boundVar k b.sort := fun eq => by rw [fresh k _ eq] at hb; contradiction
    simpa [Pool.record, Std.HashMap.getElem?_insert, ne] using hb

mutual
  private theorem compileOK {ins : Inputs} (p : Pool) (t : Tm) (ok : PoolOK ins p)
      (v : Admissible ins t)
      : PoolOK ins (compile p t).2 := by
    cases t with
    | int | bool | ref => exact ok
    | app h op s xs =>
        obtain ⟨_, _, hv⟩ := v
        obtain ⟨env, d, rule⟩ := construction hv
        have ma := (compileArgs_correct p xs ok.good).2.2
        simp only [compile]
        split
        · exact ok
        · rename_i miss
          exact recordOK (compileArgsOK p xs ok (childrenValid rule)) rule ma (by
            intro k r eq
            unfold boundVar Tm.make at eq
            injection eq with hh ho hs hx
            subst op s xs h
            exact miss)

  private theorem compileArgsOK {ins : Inputs} (p : Pool) (xs : Args) (ok : PoolOK ins p)
      (ch : ∀ t ∈ terms xs, Admissible ins t)
      : PoolOK ins (compileArgs p xs).2 := by
    cases xs with
    | nil => exact ok
    | cons t ts =>
        exact compileArgsOK (compile p t).2 ts (compileOK p t ok (ch t (by simp [terms])))
          (fun x hx => ch x (by simp [terms, hx]))
end

private theorem emitOK {ins : Inputs} {p : Pool} (c : Dag.Cmd) (ok : PoolOK ins p)
    : PoolOK ins (emit p c) := by
  refine ⟨ok.good, ok.size, ok.inputs, ?_⟩
  intro i n hi hn
  obtain ⟨b⟩ := ok.births i n hi hn
  exact ⟨{ b with }⟩

private def finalPool (p : Program) := p.cmds.toList.foldl compileCmd (initPool p)

private theorem final_ir (p : Program) : (finalPool p).ir = reify p := by
  simp [finalPool, reify, share_eq]

private theorem cmdsOK {ins : Inputs} (cs : List Command) (p : Pool) (ok : PoolOK ins p)
    (hv : ∀ t w, Command.require t w ∈ cs → Admissible ins t)
    : PoolOK ins (cs.foldl compileCmd p) := by
  induction cs generalizing p with
  | nil => exact ok
  | cons c cs ih =>
      apply ih _ _ (fun t w h => hv t w (List.mem_cons_of_mem _ h))
      cases c with
      | instr => exact emitOK _ ok
      | require t w => exact emitOK _ (compileOK _ _ ok (hv t w (by simp)))

private theorem validSort {ins : Inputs} {env : SortEnv} {d : Nat} {t : Tm} {s : Srt}
    (v : TmValid ins env d t s)
    : t.sort = s := by induction v <;> first | rfl | assumption

private theorem finalOK {p : Program} (v : ProgramValid p)
    : PoolOK p.inputs (finalPool p) :=
  cmdsOK _ _ (initOK p) fun t w h => ⟨_, _, (validSort (v.2 t w h)) ▸ v.2 t w h⟩

private def flags (p : Pool) := (p.ir.unsupported, p.ir.falsified)

mutual
  private theorem compile_flags (p : Pool) (t : Tm)
      : flags (compile p t).2 = flags p := by
    cases t with
    | bool | int | ref => rfl
    | app h op s xs =>
        simp only [compile]; split <;> first | rfl | exact compileArgs_flags p xs

  private theorem compileArgs_flags (p : Pool) (xs : Args)
      : flags (compileArgs p xs).2 = flags p := by
    cases xs with
    | nil => rfl
    | cons t ts => exact (compileArgs_flags (compile p t).2 ts).trans (compile_flags p t)
end

private theorem cmds_flags (p : Pool) (cs : List Command)
    : flags (cs.foldl compileCmd p) = flags p := by
  induction cs generalizing p with
  | nil => rfl
  | cons c cs ih =>
      rw [List.foldl_cons, ih]
      cases c <;> first | rfl | apply compile_flags

theorem reify_unsupported (p : Program) : (reify p).unsupported = none := by
  rw [← final_ir]
  exact congrArg Prod.fst (cmds_flags (initPool p) p.cmds.toList)

theorem reify_falsified (p : Program) : (reify p).falsified = p.falsified := by
  rw [← final_ir]
  exact congrArg Prod.snd (cmds_flags (initPool p) p.cmds.toList)

private theorem matchedBelow {ins : Inputs} {ns : Nodes} (sz : ins.size ≤ ns.size)
    {t : Tm} {a : Smt.Tm} (v : Admissible ins t) (w : Matches ns t a)
    : TmBelow ns.size a := by
  obtain ⟨env, d, hv⟩ := v
  cases t with
  | int | bool => subst_vars; trivial
  | ref i s =>
      obtain ⟨hi, _⟩ := construction hv
      cases w; exact Nat.lt_of_lt_of_le hi sz
  | app h op s xs =>
      cases a with
      | int | bool => contradiction
      | ref i => obtain ⟨n, hn, _⟩ := w; exact (Array.getElem?_eq_some_iff.mp hn).1

private theorem matchBelowArgs {ns : Nodes} {ins : Inputs} (sz : ins.size ≤ ns.size)
    (xs : Args) (as : List Smt.Tm) (hv : ∀ t ∈ terms xs, Admissible ins t)
    (m : MatchesArgs ns xs as)
    : ∀ a ∈ as, TmBelow ns.size a := by
  cases xs with
  | nil => cases m; simp
  | cons t ts =>
      cases as with
      | nil => contradiction
      | cons a as =>
          obtain ⟨h, hs⟩ := m
          exact List.forall_mem_cons.mpr
            ⟨
              matchedBelow sz (hv t (by simp [terms])) h,
              matchBelowArgs sz ts _ (fun x hx => hv x (by simp [terms, hx])) hs
            ⟩

private theorem Birth.below {ins : Inputs} {p : Pool} {i : Nat} {n : Dag.Node}
    (b : Birth ins p i n)
    : ∀ a ∈ n.args.toList, TmBelow i a := by
  simpa [b.made, nodeFor, ← b.age]
    using matchBelowArgs b.enough b.xs b.args (childrenValid b.valid) b.operands

private theorem pool_wf {ins : Inputs} {p : Pool} (ok : PoolOK ins p) : DagIrWF p.ir := by
  intro i hi
  have hn := getElem?_pos p.ir.nodes i hi
  by_cases h : i < ins.size
  · rw [ok.inputs i h] at hn
    injection hn with hn
    rw [← hn]; simp
  · obtain ⟨b⟩ := ok.births i _ (by omega) hn
    exact b.below

theorem reify_wf {p : Program} (v : ProgramValid p) : DagIrWF (reify p) :=
  final_ir p ▸ pool_wf (finalOK v)

private theorem not_input {ins : Inputs} {p : Pool} {i : Nat} {n : Dag.Node}
    (b : Birth ins p i n)
    : (∀ lo hi, n.op ≠ .var lo hi) ∧ (∀ lo hi, n.op ≠ .arrVar lo hi) := by
  have h := b.valid.shape
  simp only [b.made, nodeFor]
  constructor <;> intro lo hi eq <;> simp_all [Shape, Signature]

private theorem pool_bounds {ins : Inputs} {p : Pool} (ok : PoolOK ins p)
    (hv : ∀ i (h : i < ins.size), InputValid ins[i].1 ins[i].2)
    : DagIrBoundsNonempty p.ir := by
  intro i hi
  have hn := getElem?_pos p.ir.nodes i hi
  by_cases h : i < ins.size
  · rw [ok.inputs i h] at hn
    injection hn with hn
    rw [← hn]
    rcases hv i h with ⟨lo, hi, he, _, _, w⟩ | ⟨lo, hi, he, _, _, w⟩ <;> simpa [he] using w
  · obtain ⟨b⟩ := ok.births i _ (by omega) hn
    have ⟨v, a⟩ := not_input b
    split <;> grind

theorem reify_bounds_nonempty {p : Program} (v : ProgramValid p)
    : DagIrBoundsNonempty (reify p) :=
  final_ir p ▸ pool_bounds (finalOK v) v.1

/-! ## Exact capture sets and node typing -/

-- `qsort` exposes no permutation theorem. Induct on its two implementation loops.
private theorem partitionLoopPerm {n : Nat} (lt : Nat → Nat → Bool) (lo hi : Nat)
    (hhi : hi < n) (pivot : Nat) (as : Vector Nat n) (i k : Nat) (ilo : lo ≤ i)
    (ik : i ≤ k) (w : k ≤ hi)
    : (Array.qpartition.loop lt lo hi hhi pivot as i k ilo ik w).2.Perm as := by
  fun_induction Array.qpartition.loop lt lo hi hhi pivot as i k ilo ik w <;>
    first | assumption | apply Vector.Perm.trans ‹_› (Vector.swap_perm _ _) | exact Vector.swap_perm (by omega) (by omega)

private theorem partitionPerm {n : Nat} (as : Vector Nat n) (lt : Nat → Nat → Bool)
    (lo hi : Nat) (w : lo ≤ hi) (hlo : lo < n) (hhi : hi < n)
    : (Array.qpartition as lt lo hi w hlo hhi).2.Perm as := by
  unfold Array.qpartition
  apply (partitionLoopPerm ..).trans
  repeat' split
  all_goals repeat' apply (Vector.swap_perm _ _).trans
  all_goals rfl

private theorem sortLoopPerm {n : Nat} (lt : Nat → Nat → Bool) (as : Vector Nat n)
    (lo hi : Nat) (w : lo ≤ hi) (hlo : lo < n) (hhi : hi < n)
    : (Array.qsort.sort lt as lo hi w hlo hhi).Perm as := by
  fun_induction Array.qsort.sort lt as lo hi w hlo hhi <;>
    first | rfl | grind [partitionPerm, Vector.Perm.trans]

private theorem qsortMem (as : Array Nat) (b : Nat) : b ∈ as.qsort (· < ·) ↔ b ∈ as := by
  unfold Array.qsort
  split
  · rfl
  · exact (sortLoopPerm ..).toArray.mem_iff

private theorem foldPushMem (xs : List Nat) (a : Array Nat) (b : Nat)
    : b ∈ xs.foldl (fun u x => if u.contains x then u else u.push x) a
      ↔ b ∈ a ∨ b ∈ xs := by
  induction xs generalizing a with
  | nil => simp
  | cons x xs ih => simp only [List.foldl_cons, ih, List.mem_cons]; split <;> grind

private theorem unionMem (a c : Array Nat) (b : Nat)
    : b ∈ Dag.unionBvs a c ↔ b ∈ a ∨ b ∈ c := by
  unfold Dag.unionBvs
  split
  · simp_all
  split
  · simp_all
  rw [qsortMem, ← Array.foldl_toList, foldPushMem]; simp

private theorem foldUnionMem (ir : Dag.Ir) (xs : List Smt.Tm) (a : Array Nat) (b : Nat)
    : b ∈ xs.foldl (fun u t => Dag.unionBvs u (Dag.bvsOf ir t)) a
      ↔ b ∈ a ∨ ∃ t ∈ xs, b ∈ Dag.bvsOf ir t := by
  induction xs generalizing a with
  | nil => simp
  | cons x xs ih => simp only [List.foldl_cons, ih, unionMem, List.mem_cons]; grind

private def removed (n : Dag.Node) : Array Nat :=
  match n.op with
  | .lam | .fold _ => #[Dag.bvarId n.args[0]!]
  | .scan => #[Dag.bvarId n.args[0]!, Dag.bvarId n.args[1]!]
  | _ => #[]

private theorem Birth.summary {ins : Inputs} {p : Pool} {i : Nat} {n : Dag.Node}
    (b : Birth ins p i n) (x : Nat)
    : x ∈ n.bvs
      ↔ if n.op = .bvar then
          x = i
        else
          (∃ t ∈ n.args.toList, x ∈ tmBvs p.ir t) ∧ x ∉ removed n := by
  have transfer (t : Smt.Tm) (h : t ∈ b.args) : Dag.bvsOf b.old t = tmBvs p.ir t := by
    have hb := matchBelowArgs b.enough b.xs b.args (childrenValid b.valid) b.operands _ h
    cases t with
    | int | bool => rfl
    | ref j =>
        have hj : j < b.old.nodes.size := hb
        simp [Dag.bvsOf, tmBvs, getElem!_pos, hj, b.extendsOld _ _ (getElem?_pos b.old.nodes j hj)]
  have test : (b.op == .bvar) = decide (b.op = .bvar) := by cases b.op <;> rfl
  by_cases hop : b.op = .bvar <;> simp [b.made, nodeFor, removed, test, foldUnionMem, b.age, hop, show (Op.bvar == .bvar) = true from rfl] <;> grind

private theorem matchArgs_map {α : Type} (f : Tm → α) (g : Smt.Tm → α) {ns : Nodes}
    (xs : Args) (as : List Smt.Tm) (m : MatchesArgs ns xs as)
    (rel : ∀ t ∈ terms xs, ∀ a, Matches ns t a → g a = f t)
    : as.map g = (terms xs).map f := by
  cases xs with
  | nil => cases m; rfl
  | cons t ts =>
      cases as with
      | nil => contradiction
      | cons a as =>
          simp only [terms, List.map_cons, rel t (by simp [terms]) a m.1,
            matchArgs_map f g ts as m.2 (fun t h => rel t (by simp [terms, h]))]

private theorem matchSort {ins : Inputs} {p : Pool} (ok : PoolOK ins p) {t : Tm}
    {a : Smt.Tm} (v : Admissible ins t) (m : Matches p.ir.nodes t a)
    : tmSort p.ir a = some t.sort := by
  obtain ⟨env, d, hv⟩ := v
  cases t with
  | bool | int => cases m; rfl
  | ref i s =>
      obtain ⟨hi, hs⟩ := construction hv
      cases m; simp [tmSort, ok.inputs i hi, hs, Tm.sort]
  | app h op s xs =>
      cases a with
      | int | bool => contradiction
      | ref i => obtain ⟨n, hn, _, hs, _⟩ := m; simp [tmSort, hn, hs, Tm.sort]

private theorem matchArgs_at {ns : Nodes} (xs : Args) (as : List Smt.Tm)
    (m : MatchesArgs ns xs as) (i : Nat)
    : ((terms xs)[i]?.isSome = as[i]?.isSome)
      ∧ ∀ t a, (terms xs)[i]? = some t → as[i]? = some a → Matches ns t a := by
  cases xs with
  | nil => cases m; simp [terms]
  | cons t ts =>
      cases as with
      | nil => contradiction
      | cons a as =>
          cases i with
          | zero => simpa [terms] using m.1
          | succ i => exact matchArgs_at ts as m.2 i

private theorem input_op {ins : Inputs}
    (hv : ∀ i (h : i < ins.size), InputValid ins[i].1 ins[i].2) (i : Nat)
    (h : i < ins.size)
    : (∃ lo hi, ins[i].1 = .var lo hi) ∨ ∃ lo hi, ins[i].1 = .arrVar lo hi := by
  rcases hv i h with ⟨lo, hi, he, _⟩ | ⟨lo, hi, he, _⟩ <;> grind

/-- A binder node remembers its lexical level in its operands and its unique ID in the memo. -/
private theorem binderInfo {ins : Inputs} {p : Pool} (ok : PoolOK ins p)
    (hv : ∀ i (h : i < ins.size), InputValid ins[i].1 ins[i].2) {k : Nat} {s : Srt}
    {a : Smt.Tm} (m : Matches p.ir.nodes (boundVar k s) a)
    : ∃ i n,
        a = .ref i
        ∧ p.ir.nodes[i]? = some n
        ∧ n.op = .bvar
        ∧ n.srt = s
        ∧ n.args = #[.int k, .bool (s == .bool)]
        ∧ p.memo[boundVar k s]? = some a := by
  cases a with
  | int | bool => contradiction
  | ref i =>
      obtain ⟨n, hn, ho, hs, ha⟩ := m
      have argsEq : n.args = #[.int k, .bool (s == .bool)] := by
        apply Array.toList_inj.mp
        change MatchesArgs _ (binderArgs k s) n.args.toList at ha
        generalize n.args.toList = as at *
        rcases as with _ | ⟨a, as⟩ <;> first | contradiction | skip
        rcases as with _ | ⟨b, bs⟩
        · exact False.elim ha.2
        change a = .int k ∧ b = .bool (s == .bool) ∧ bs = [] at ha
        obtain ⟨rfl, rfl, rfl⟩ := ha; rfl
      refine ⟨i, n, rfl, hn, ho, hs, argsEq, ?_⟩
      by_cases small : i < ins.size
      · have h := ok.inputs i small
        rcases input_op hv i small with ⟨lo, hi, eq⟩ | ⟨lo, hi, eq⟩ <;> grind
      obtain ⟨b⟩ := ok.births i n (by omega) hn
      have op : b.op = .bvar := by simpa [b.made, nodeFor] using ho
      have sr : b.sort = s := by simpa [b.made, nodeFor] using hs
      have shape := b.valid.shape
      have hd := b.valid.canonical
      rw [op] at shape
      obtain ⟨l, _, _, hx⟩ := shape
      have ma := b.operands
      rw [hx] at ma
      have eq : b.args = [.int k, .bool (s == .bool)] := by
        simpa [b.made, nodeFor, ← Array.toList_inj] using argsEq
      rw [eq] at ma
      have eqk : l = k := by have h : (.int k : Smt.Tm) = .int l := ma.1; grind
      rw [← sr]
      apply b.interned
      rw [hd, op, hx, eqk]; rfl

private abbrev InputsOK (ins : Inputs) :=
  ∀ i (h : i < ins.size), InputValid ins[i].1 ins[i].2

private def Binder (p : Pool) (k : Nat) (s : Srt) (i : Nat) :=
  Matches p.ir.nodes (boundVar k s) (.ref i)

private theorem binderEq {ins : Inputs} {p : Pool} (ok : PoolOK ins p) (hv : InputsOK ins)
    {k l i j : Nat} {s r : Srt} (a : Binder p k s i) (b : Binder p l r j)
    : i = j ↔ k = l ∧ s = r := by
  obtain ⟨_, n, ha, hn, _, hs, hx, hm⟩ := binderInfo ok hv a
  obtain ⟨_, m, hb, ho, _, hr, hy, hp⟩ := binderInfo ok hv b
  constructor
  · intro eq; subst j; grind
  · rintro ⟨rfl, rfl⟩; grind

private theorem binderTerm {ins : Inputs} {p : Pool} (ok : PoolOK ins p)
    (hv : InputsOK ins) {k : Nat} {s : Srt} {a : Smt.Tm}
    (m : Matches p.ir.nodes (boundVar k s) a)
    : Binder p k s (Dag.bvarId a) ∧ IsBinder p.ir s a := by
  obtain ⟨i, n, rfl, hn, ho, hs, _⟩ := binderInfo ok hv m
  obtain ⟨hi, rfl⟩ := Array.getElem?_eq_some_iff.mp hn
  exact ⟨m, hi, ho, hs⟩

private theorem matchedOperand {ns : Nodes} {xs : Args} {args : Array Smt.Tm}
    (ma : MatchesArgs ns xs args.toList) {i : Nat} {t : Tm} (h : (terms xs)[i]? = some t)
    : ∃ hi : i < args.size, Matches ns t args[i] := by
  have ⟨sz, rel⟩ := matchArgs_at xs args.toList ma i
  have hi : i < args.size := by simpa [h] using sz.symm
  exact ⟨hi, rel _ _ h (by simp [hi])⟩

private theorem headerAt {ns : Nodes} {xs : Args} {args : Array Smt.Tm}
    (ma : MatchesArgs ns xs args.toList) {i : Nat} {t : Tm} (h : (terms xs)[i]? = some t)
    : Matches ns t args[i]! := by
  obtain ⟨hi, rel⟩ := matchedOperand ma h
  simpa [getElem!_pos, hi] using rel

private def Headers (p : Pool) (d : Nat) (n : Dag.Node) : Prop :=
  match n.op with
  | .lam | .fold _ =>
      Binder p d .int (Dag.bvarId n.args[0]!) ∧ IsBinder p.ir .int n.args[0]!
  | .scan =>
      (Binder p d .int (Dag.bvarId n.args[0]!) ∧ IsBinder p.ir .int n.args[0]!)
      ∧ (Binder p (d + 1) n.srt.elem (Dag.bvarId n.args[1]!)
          ∧ IsBinder p.ir n.srt.elem n.args[1]!)
  | _ => True

private theorem headers {ins : Inputs} {p : Pool} (ok : PoolOK ins p) (hv : InputsOK ins)
    {env : SortEnv} {d : Nat} {xs : Args} {n : Dag.Node}
    (sh : Shape env d n.op n.srt xs) (ma : MatchesArgs p.ir.nodes xs n.args.toList)
    : Headers p d n := by
  unfold Headers
  split
  · rename_i h; obtain ⟨e, body, _, eq, _⟩ := h ▸ sh
    exact binderTerm ok hv (headerAt ma (i := 0) (by simp [eq]))
  · rename_i k h; obtain ⟨lo, hi, cond, val, df, eq, _⟩ := h ▸ sh
    exact binderTerm ok hv (headerAt ma (i := 0) (by simp [eq]))
  · rename_i h; obtain ⟨e, init, step, sr, eq, _⟩ := h ▸ sh
    constructor
    · exact binderTerm ok hv (headerAt ma (i := 0) (by simp [eq]))
    · simp only [sr, Srt.elem]; exact binderTerm ok hv (headerAt ma (i := 1) (by simp [eq]))
  · trivial

private def Free (p : Pool) (env : SortEnv) (d x : Nat) :=
  ∃ k s, k < d ∧ env k = some s ∧ Binder p k s x

private theorem unbind {ins : Inputs} {p : Pool} (ok : PoolOK ins p) (hv : InputsOK ins)
    {env : SortEnv} {d x b : Nat} {s : Srt} (hb : Binder p d s b)
    (f : Free p (bindSort env d s) (d + 1) x)
    : Free p env d x ∨ x = b := by
  obtain ⟨k, r, hk, hr, hm⟩ := f
  by_cases eq : k = d
  · subst k; simp [bindSort] at hr; subst r; exact .inr ((binderEq ok hv hm hb).2 ⟨rfl, rfl⟩)
  · exact .inl ⟨k, r, by omega, by simpa [bindSort, eq] using hr, hm⟩

private theorem notNew {ins : Inputs} {p : Pool} (ok : PoolOK ins p) (hv : InputsOK ins)
    {env : SortEnv} {d x b k : Nat} {s : Srt} (f : Free p env d x) (hb : Binder p k s b)
    (h : d ≤ k)
    : x ≠ b := by
  obtain ⟨l, r, hl, _, hm⟩ := f
  intro eq; have := ((binderEq ok hv hm hb).1 eq).1; omega

private theorem freeExit {ins : Inputs} {p : Pool} (ok : PoolOK ins p) (hv : InputsOK ins)
    {n : Dag.Node} {d i x : Nat} {env : SortEnv} (hs : Headers p d n)
    (f
      : let c := childCtx n.op n.srt env d i;
        Free p c.1 c.2 x)
    : Free p env d x ∨ x ∈ removed n := by
  by_cases under : underBinder n.op i = true
  · simp only [childCtx, under, Bool.not_true, Bool.false_eq_true, ite_false] at f
    cases op : n.op <;> simp [op, underBinder] at under <;> simp [op, Headers, removed] at hs f ⊢
    all_goals first
      | exact unbind ok hv hs.1 f
      | rcases unbind ok hv hs.2.1 f with f | eq
        · rcases unbind ok hv hs.1.1 f with f | eq <;> grind
        · grind
  · exact .inl (by simpa [childCtx, under] using f)

private theorem excluded {ins : Inputs} {p : Pool} (ok : PoolOK ins p) (hv : InputsOK ins)
    {n : Dag.Node} {d i x : Nat} {env : SortEnv} (hs : Headers p d n)
    (f
      : let c := childCtx n.op n.srt env d i;
        Free p c.1 c.2 x)
    {bound : List Nat} (scope : operandScope n i = some bound) (out : x ∉ bound)
    : x ∉ removed n := by
  by_cases under : underBinder n.op i = true
  · have eq : (removed n).toList = bound := by
      cases op : n.op <;> simp [underBinder, op] at under <;>
        simp [operandScope, op, removed] at scope ⊢ <;> (try split at scope) <;> grind
    simpa [← eq] using out
  · have fo : Free p env d x := by simpa [childCtx, under] using f
    cases op : n.op <;> simp [Headers, op, removed] at hs ⊢
    all_goals first | exact notNew ok hv fo hs.1 (by omega) | exact ⟨notNew ok hv fo hs.1.1 (by omega), notNew ok hv fo hs.2.1 (by omega)⟩

private theorem appBirth {ins : Inputs} {p : Pool} (ok : PoolOK ins p) (hv : InputsOK ins)
    {n : Dag.Node} {i d : Nat} {env : SortEnv} {xs : Args} (hn : p.ir.nodes[i]? = some n)
    (sh : Shape env d n.op n.srt xs)
    : Nonempty (Birth ins p i n) := by
  by_cases hi : i < ins.size
  · have eq := ok.inputs i hi; rw [hn] at eq; injection eq with eq; subst n
    rcases input_op hv i hi with ⟨lo, hi, he⟩ | ⟨lo, hi, he⟩ <;> simp [he, Shape, Signature] at sh
  · exact ok.births i n (by omega) hn

private theorem sourceOperand {ns : Nodes} {xs : Args} {args : Array Smt.Tm}
    (ma : MatchesArgs ns xs args.toList) (i : Nat) (hi : i < args.size)
    : ∃ t, (terms xs)[i]? = some t ∧ Matches ns t args[i] := by
  have ⟨sz, rel⟩ := matchArgs_at xs args.toList ma i
  cases h : (terms xs)[i]? with
  | none => simp [h, hi] at sz
  | some t => exact ⟨t, rfl, rel _ _ h (by simp [hi])⟩

private theorem matchFree {ins : Inputs} {p : Pool} (ok : PoolOK ins p)
    (hv : InputsOK ins) {env : SortEnv} {d : Nat} {t : Tm} {s : Srt}
    (v : TmValid ins env d t s) {a : Smt.Tm} (m : Matches p.ir.nodes t a) (x : Nat)
    (hx : x ∈ tmBvs p.ir a)
    : Free p env d x := by
  induction v generalizing a with
  | weaken _ hd hb ih =>
      obtain ⟨l, r, hl, hr, bind⟩ := ih m hx
      exact ⟨l, r, Nat.lt_of_lt_of_le hl hd, hb l r hl hr, bind⟩
  | int | bool => cases m; simp [tmBvs] at hx
  | ref hi _ => cases m; simp [tmBvs, ok.inputs _ hi] at hx
  | @app env d op s xs shape _ ih =>
      cases a with
      | int | bool => contradiction
      | ref i =>
          obtain ⟨n, hn, rfl, rfl, ma⟩ := m
          obtain ⟨b⟩ := appBirth ok hv hn shape
          have sum := (b.summary x).mp (by simpa [tmBvs, hn] using hx)
          split at sum
          · rename_i hop
            obtain ⟨k, hk, hs, hxs⟩ := hop ▸ shape
            subst xs x
            refine ⟨k, n.srt, hk, hs, ?_⟩
            exact ⟨n, hn, hop, rfl, ma⟩
          · obtain ⟨⟨a, ha, hx⟩, out⟩ := sum
            obtain ⟨j, hj⟩ := List.mem_iff_getElem?.mp ha
            rw [Array.getElem?_toList] at hj
            obtain ⟨hj', rfl⟩ := Array.getElem?_eq_some_iff.mp hj
            obtain ⟨t, ht, hm⟩ := sourceOperand ma j hj'
            exact (freeExit ok hv (headers ok hv shape ma) (i := j) (ih j t ht hm hx)).resolve_right out

private theorem shapeTyped {ins : Inputs} {p : Pool} (ok : PoolOK ins p)
    (hv : InputsOK ins) {n : Dag.Node} {i d : Nat} {env : SortEnv} {xs : Args}
    (hn : p.ir.nodes[i]? = some n) (sh : Shape env d n.op n.srt xs)
    (ma : MatchesArgs p.ir.nodes xs n.args.toList) (hc : ∀ t ∈ terms xs, Admissible ins t)
    : NodeTyped p.ir n := by
  have sm := matchArgs_map (fun t => some t.sort) (tmSort p.ir) xs _ ma (fun t h _ => matchSort ok (hc t h))
  have allBool (h : ∀ s ∈ (terms xs).map Tm.sort, s = .bool) : ∀ a ∈ n.args.toList, tmSort p.ir a = some .bool := by
    intro a ha
    have H := List.mem_map_of_mem (f := tmSort p.ir) ha
    rw [sm] at H
    obtain ⟨t, ht, eq⟩ := List.mem_map.mp H
    rw [← eq, h _ (List.mem_map_of_mem ht)]
  have hdr := headers ok hv sh ma
  have sig : n.args.toList.map (tmSort p.ir) = ((terms xs).map Tm.sort).map some := by simpa [Function.comp_def] using sm
  have bs (k : Nat) (r : Srt) : (boundVar k r).sort = r := rfl
  cases hop : n.op <;> simp only [Shape, hop, Signature, NodeTyped, Headers] at sh hdr ⊢
  case bvar =>
    obtain ⟨k, _, _, hx⟩ := sh
    subst xs
    have hm : Binder p k n.srt i := ⟨n, hn, hop, rfl, ma⟩
    obtain ⟨_, n', _, _, _, _, ha, _⟩ := binderInfo ok hv hm
    exact ⟨k, by grind⟩
  case lam =>
    obtain ⟨e, body, sr, eq, sb⟩ := sh; exact ⟨
      e,
      sr,
      by simpa [eq, sb, bs] using sig,
      hdr.2
    ⟩
  case scan =>
    obtain ⟨e, init, step, sr, eq, si, ss⟩ := sh
    have ne : n.args[0]! ≠ n.args[1]! := by
      intro he
      have hk := ((binderEq ok hv hdr.1.1 hdr.2.1).1 (congrArg Dag.bvarId he)).1; omega
    exact ⟨
      e,
      sr,
      by simpa [eq, si, ss, bs] using sig,
      hdr.1.2,
      by simpa [sr, Srt.elem] using hdr.2.2,
      ne
    ⟩
  case fold k =>
    obtain ⟨lo, hi, cond, val, df, eq, hl, hh, hc, hk⟩ := sh
    refine ⟨hdr.2, ?_⟩
    cases k <;> simp_all [FoldSignature] <;> grind
  all_goals grind

private theorem alignEach {ns : Nodes} {xs : List Command} {ys : List Dag.Cmd}
    (w : Align ns xs ys) (P : Command → Prop) (Q : Dag.Cmd → Prop)
    (rel : ∀ c ∈ xs, ∀ b, CommandMatches ns c b → (P c ↔ Q b))
    : (∀ c ∈ xs, P c) ↔ ∀ b ∈ ys, Q b := by
  induction w with
  | nil => simp
  | snoc _ cm ih =>
      simp only [List.forall_mem_append, List.forall_mem_singleton]
      rw [ih (fun c h => rel c (by simp [h])) , rel _ (by simp) _ cm]

private theorem pool_typed {p : Program} (v : ProgramValid p)
    : DagIrTyped (finalPool p).ir := by
  let q := finalPool p
  have ok : PoolOK p.inputs q := finalOK v
  have hv : InputsOK p.inputs := v.1
  have localNode (i : Nat) (hi : i < q.ir.nodes.size)
      : NodeTyped q.ir q.ir.nodes[i]
        ∧ (q.ir.nodes[i].op = .bvar → i ∈ q.ir.nodes[i].bvs.toList)
        ∧ ∀ j (hj : j < q.ir.nodes[i].args.size) bound,
            operandScope q.ir.nodes[i] j = some bound
            → ∀ x ∈ (tmBvs q.ir q.ir.nodes[i].args[j]).toList,
                x ∉ bound → x ∈ q.ir.nodes[i].bvs.toList := by
    have hn := getElem?_pos q.ir.nodes i hi
    by_cases small : i < p.inputs.size
    · rw [ok.inputs i small] at hn; injection hn with hn; rw [← hn]
      rcases hv i small with ⟨lo, hi, op, sr, bb, _⟩ | ⟨lo, hi, op, sr, bb, _⟩ <;> simp_all [NodeTyped]
    obtain ⟨b⟩ := ok.births i _ (by omega) hn
    have ma := weakenArgs b.extendsOld b.xs b.args b.operands
    have ma' : MatchesArgs q.ir.nodes b.xs q.ir.nodes[i].args.toList := by
      simpa [b.made, nodeFor] using ma
    have sh : Shape b.env b.depth q.ir.nodes[i].op q.ir.nodes[i].srt b.xs := by
      simpa [b.made, nodeFor] using b.valid.shape
    refine ⟨shapeTyped ok hv hn sh ma' (childrenValid b.valid), ?_, ?_⟩
    · intro he; simpa [he] using (b.summary i).2 (by simp [he])
    · intro j hj bound sc x hx out
      obtain ⟨t, ht, hm⟩ := sourceOperand ma' j hj
      have ch := b.valid.child j t ht
      have fr := matchFree ok hv ch hm x (by simpa using hx)
      have fr'
          : let c := childCtx q.ir.nodes[i].op q.ir.nodes[i].srt b.env b.depth j;
            Free q c.1 c.2 x := by
        simpa [b.made, nodeFor] using fr
      have nb : q.ir.nodes[i].op ≠ .bvar := by intro h; simp [operandScope, h] at sc
      have hs := excluded ok hv (headers ok hv sh ma') fr' sc out
      simpa using (b.summary x).2 (by simp only [nb, ite_false]; exact ⟨⟨q.ir.nodes[i].args[j], by simp, by simpa using hx⟩, hs⟩)
  refine ⟨
    fun i hi => (localNode i hi).1,
    fun i hi => (localNode i hi).2.1,
    fun i hi => (localNode i hi).2.2,
    ?_
  ⟩
  have al : Align q.ir.nodes p.cmds.toList q.ir.cmds.toList := final_ir p ▸ reify_correct p
  let Q : Dag.Cmd → Prop := fun c => match c with
    | .instr _ => True
    | .require a _ => TmBelow q.ir.nodes.size a ∧ tmBvs q.ir a = #[] ∧ tmSort q.ir a = some .bool
  have H :=
    (alignEach al (fun _ => True) Q
      (by
        intro c hc y cm; cases cm with
        | instr => rfl
        | require why hm =>
            have tv := v.2 _ why hc
            have adm : Admissible p.inputs _ := ⟨_, _, (validSort tv) ▸ tv⟩
            refine iff_of_true trivial
              ⟨
                matchedBelow ok.size adm hm,
                Array.toList_inj.mp ?_,
                by rw [matchSort ok adm hm, validSort tv]
              ⟩
            apply List.eq_nil_iff_forall_not_mem.mpr
            intro x hx; obtain ⟨_, _, ha, _, _⟩ := matchFree ok hv tv hm x (by simpa using hx); omega)).mp
      (by simp)
  exact fun a w hm => H (.require a w) hm

theorem reify_typed {p : Program} (v : ProgramValid p) : DagIrTyped (reify p) :=
  final_ir p ▸ pool_typed v

/-! ## Denotation under corresponding environments -/

/-- Lexical values and DAG-indexed values agree exactly at the live, well-sorted slots. -/
private structure Envs (p : Pool) (env : SortEnv) (d : Nat) (e g : Assignment)
    : Prop where
  typed : ∀ k s, k < d → env k = some s → (e k).hasSort s
  same : ∀ k s i, k < d → env k = some s → Binder p k s i → g i = e k

private theorem Envs.push {ins : Inputs} {p : Pool} (ok : PoolOK ins p)
    (hv : InputsOK ins) {env : SortEnv} {d b : Nat} {s : Srt} {e g : Assignment}
    (h : Envs p env d e g) (hb : Binder p d s b) {v : Value} (hs : v.hasSort s)
    : Envs p (bindSort env d s) (d + 1) (assign e d v) (assign g b v) := by
  constructor
  · intro k r hk hr; by_cases eq : k = d
    · subst k; simp_all [bindSort, assign]
    · exact (by simpa [assign, eq] using h.typed k r (by omega) (by simpa [bindSort, eq] using hr))
  · intro k r j hk hr hj; by_cases eq : k = d
    · subst k; simp [bindSort] at hr; subst r
      simp [assign, (binderEq ok hv hj hb).2 ⟨rfl, rfl⟩]
    · have ne : j ≠ b := fun he => eq ((binderEq ok hv hj hb).1 he).1
      simpa [assign, eq, ne] using h.same k r j (by omega) (by simpa [bindSort, eq] using hr) hj

private theorem means (σ : Assignment) (xs : Args)
    : xs.eval σ = (terms xs).map (Tm.eval σ) := by
  cases xs with
  | nil => rfl
  | cons t ts => exact congrArg (t.eval σ :: ·) (means σ ts)

private theorem levels (xs : Args)
    : xs.levels
      = (((terms xs)[0]?.map Tm.level).getD 0, ((terms xs)[1]?.map Tm.level).getD 0) := by
  cases xs with
  | nil => rfl
  | cons t ts => cases ts <;> rfl

private theorem zeroSort (s : Srt) : (Value.zero s).hasSort s := by
  induction s with
  | bool | int => trivial
  | arr s ih => exact fun _ => ih

private theorem applySort {s : Srt} {v : Value} (h : v.hasSort (.arr s)) (k : Int)
    : (v.atIdx k).hasSort s := by
  cases v <;> first | contradiction | apply h

private theorem negBool {v : Value} (h : v.hasSort .bool) : v.neg = !v.b := by
  cases v <;> first | contradiction | rfl

private theorem countFold (xs : List Bool) (start : Int)
    : xs.foldl (fun (n : Int) b => if b then n + 1 else n) start
      = start + (xs.countP id : Int) := by
  induction xs generalizing start with
  | nil => simp
  | cons b bs ih => cases b <;> simp [ih] <;> omega

private theorem bitsEq {α : Type} (xs : List α) (f : α → Bool) (n : Nat) (g : Nat → Bool)
    (sz : n = xs.length) (h : ∀ i (hi : i < xs.length), g i = f xs[i])
    : (List.range n).map g = xs.map f := by
  apply List.ext_getElem?
  intro i; by_cases hi : i < xs.length <;> simp [sz, hi, h]

private theorem orAll {α : Type} (xs : List α) (f : α → Bool) (n : Nat) (g : Nat → Bool)
    (h : (List.range n).map g = xs.map f)
    : (List.range n).all g = xs.all f
      ∧ (List.range n).any g = xs.any f
      ∧ (List.range n).foldl (fun (v : Int) i => if g i then v + 1 else v) 0
        = (xs.countP f : Int) := by
  refine ⟨
    by simpa using congrArg (List.all · id) h,
    by simpa using congrArg (List.any · id) h,
    ?_
  ⟩
  simpa [List.foldl_map]
    using (countFold ((List.range n).map g) 0).trans
      (congrArg (fun l : List Bool => 0 + (l.countP id : Int)) h)

private theorem regularEval (op : Op) (s : Srt) (args : Array Smt.Tm) (bvs : Array Nat)
    (σ e g : Assignment) (id : Nat) (ev : Assignment → Smt.Tm → Value) (lv : Nat × Nat)
    (xs : List Meaning) (ss : List Srt) (sig : Signature op s ss)
    (sz : args.size = xs.length) (len : ss.length = xs.length)
    (A : ∀ i (df : Smt.Tm), i < ss.length → ev g (args.getD i df) = xs[i]! e)
    (S : ∀ (i : Nat) (r : Srt), ss[i]? = some r → (xs[i]! e).hasSort r)
    : (interpret op s lv xs e).hasSort s
      ∧ evalOp σ g id ⟨op, args, s, bvs⟩ ev = interpret op s lv xs e := by
  have bits (df : Smt.Tm) := orAll xs (fun x => (x e).b) args.size
    (fun i => (ev g (args.getD i df)).b) (bitsEq _ _ _ _ sz (fun i hi => by rw [A i df (by omega), getElem!_pos xs i hi]))
  cases op <;> simp only [Signature] at sig
  case zero => obtain ⟨rfl, _⟩ := sig; exact ⟨zeroSort _, rfl⟩
  case and =>
    obtain ⟨rfl, _⟩ := sig; exact ⟨trivial, congrArg Value.bool (bits (.bool true)).1⟩
  case or =>
    obtain ⟨rfl, _⟩ := sig; exact ⟨trivial, congrArg Value.bool (bits (.bool false)).2.1⟩
  case count =>
    obtain ⟨rfl, _⟩ := sig; exact ⟨trivial, congrArg Value.int (bits (.bool false)).2.2⟩
  case not =>
    obtain ⟨rfl, rfl⟩ := sig; exact ⟨
      trivial,
      by simp (disch := simp) only [interpret, evalOp, A, negBool (S 0 .bool rfl)]
    ⟩
  case ite =>
    subst ss; simp (disch := simp) only [interpret, evalOp, A, and_true]; split <;> first | exact S 1 _ rfl | exact S 2 _ rfl
  case eq =>
    obtain ⟨rfl, h | h⟩ := sig <;> subst ss <;> exact ⟨trivial, by simp (disch := simp) only [interpret, evalOp, A]⟩
  case select =>
    subst ss; exact ⟨
      applySort (S 0 _ rfl) _,
      by simp (disch := simp) only [interpret, evalOp, A]
    ⟩
  case store =>
    obtain ⟨r, rfl, rfl⟩ := sig
    refine ⟨fun k => ?_, by simp (disch := simp) only [interpret, evalOp, A, beq_iff_eq]⟩
    dsimp only [interpret]; split <;> first | exact S 2 _ rfl | exact applySort (S 0 _ rfl) _
  all_goals obtain ⟨rfl, rfl⟩ := sig; exact ⟨trivial, by simp (disch := simp) only [interpret, evalOp, A]⟩

private theorem scanExact (s : Srt) (init start : Value) (step next : Int → Value → Value)
    (h0 : init.hasSort s ∧ start = init)
    (hs : ∀ k v, v.hasSort s → (step k v).hasSort s ∧ next k v = step k v) (k : Int)
    : let run := (List.range k.toNat).foldl (fun v i => step (i + 1 : Nat) v) init
      run.hasSort s ∧ evalScan start next k = run := by
  have run (m : Nat) :
      let v := (List.range m).foldl (fun v i => step (i+1 : Nat) v) init
      v.hasSort s ∧ evalScan.go start next m = v := by
    induction m with
    | zero => exact h0
    | succ m ih =>
        simp only [List.range_succ, List.foldl_append, List.foldl_cons, List.foldl_nil, evalScan.go]
        rw [ih.2]; exact hs _ _ ih.1
  unfold evalScan
  split
  · rename_i h; have hz : k.toNat = 0 := by omega
    simpa [hz] using h0
  · exact run _

private theorem foldExact (kind : FoldKind) (s vs ds : Srt)
    (sig : FoldSignature kind s vs ds) (lo hi : Int) (cond : Int → Bool)
    (val : Int → Value) (df : Value) (vh : ∀ k, (val k).hasSort vs) (dh : df.hasSort ds)
    : (foldValue kind lo hi cond val df).hasSort s
      ∧ evalFold kind lo hi cond val df = foldValue kind lo hi cond val df := by
  unfold evalFold
  by_cases he : hi < lo
  · have hz : (hi-lo+1).toNat = 0 := by omega
    simp only [he, ite_true, foldValue, hz, List.range_zero, List.map_nil]
    cases kind <;> simp only [FoldSignature] at sig <;> cases df <;>
      simp_all [Value.hasSort, Value.i]
  · simp only [he, ite_false, foldValue]
    have picked (o : Option Int) (vh : ∀ k, (val k).hasSort s) (dh : df.hasSort s) :
        ((o.map val).getD df).hasSort s ∧ (match o with | some k => val k | none => df) = (o.map val).getD df := by
      cases o <;> simp [vh, dh]
    cases kind <;> simp only [FoldSignature] at sig
    case last | first => obtain ⟨rfl, rfl⟩ := sig; exact picked _ vh dh
    all_goals simp_all [Value.hasSort]

private abbrev ChildSem (p : Pool) (σ : Assignment) (env : SortEnv) (d : Nat)
    (n : Dag.Node) (xs : Args) (ev : Assignment → Smt.Tm → Value) :=
  ∀ i t,
    (terms xs)[i]? = some t
    → ∀ e g,
        let c := childCtx n.op n.srt env d i
        Envs p c.1 c.2 e g
        → ∀ df, (t.eval σ e).hasSort t.sort ∧ ev g (n.args.getD i df) = t.eval σ e

private theorem matchLen {ns : Nodes} {xs : Args} {args : Array Smt.Tm}
    (ma : MatchesArgs ns xs args.toList)
    : args.size = (terms xs).length := by
  simpa using congrArg List.length (matchArgs_map (fun _ => ()) (fun _ => ()) xs _ ma (by simp))

private theorem nodeSem {ins : Inputs} {p : Pool} (ok : PoolOK ins p) (hv : InputsOK ins)
    {env : SortEnv} {d id : Nat} {n : Dag.Node} {xs : Args}
    (hn : p.ir.nodes[id]? = some n) (sh : Shape env d n.op n.srt xs)
    (ma : MatchesArgs p.ir.nodes xs n.args.toList) (σ : Assignment)
    (ev : Assignment → Smt.Tm → Value) (ih : ChildSem p σ env d n xs ev)
    (e g : Assignment) (ctx : Envs p env d e g)
    : let v := interpret n.op n.srt xs.levels (xs.eval σ) e
      v.hasSort n.srt ∧ evalOp σ g id n ev = v := by
  have regular (sig : Signature n.op n.srt ((terms xs).map Tm.sort))
      (no : ∀ j, childCtx n.op n.srt env d j = (env, d)) :
      (interpret n.op n.srt xs.levels (xs.eval σ) e).hasSort n.srt ∧
        evalOp σ g id n ev = interpret n.op n.srt xs.levels (xs.eval σ) e := by
    have rel (i : Nat) (hi : i < (terms xs).length) (df : Smt.Tm) :=
      ih i (terms xs)[i] (getElem?_pos (terms xs) i hi) e g (by simpa [no] using ctx) df
    apply regularEval _ _ _ _ _ _ _ _ _ _ _ _ sig (by simp [means, matchLen ma]) (by simp [means])
    · intro i df hi; simp only [List.length_map] at hi
      simpa [means, List.getElem!_eq_getElem?_getD, hi] using (rel i hi df).2
    · intro i r hr
      obtain ⟨hi, eq⟩ := List.getElem?_eq_some_iff.mp hr
      simp only [List.length_map] at hi
      simpa [means, List.getElem!_eq_getElem?_getD, hi, ← eq] using (rel i hi (.int 0)).1
  have hdr := headers ok hv sh ma
  have getSlot (i : Nat) (t : Tm) (hi : (terms xs)[i]? = some t) (df : Smt.Tm) : n.args.getD i df = n.args[i]! := by
    obtain ⟨ha, _⟩ := matchedOperand ma hi
    simp [Array.getD_eq_getD_getElem?, ha, getElem!_pos]
  cases hop : n.op <;> try (rw [← hop]; exact regular (by simpa [hop, Shape] using sh) (by simp [childCtx, hop, underBinder]))
  case bvar =>
    obtain ⟨k, hk, hs, hxs⟩ := hop ▸ sh
    subst xs
    have hb : Binder p k n.srt id := ⟨n, hn, hop, rfl, ma⟩
    exact (by
      simpa [hop, interpret, evalOp, Args.eval, Tm.eval, Value.i]
        using And.intro (ctx.typed k _ hk hs) (ctx.same k _ id hk hs hb))
  case lam =>
    obtain ⟨s, t, sr, eq, ts⟩ := hop ▸ sh
    simp only [Headers, hop] at hdr
    have hb := hdr.1
    have body (k : Int) := ih 1 t (by simp [eq]) (assign e d (.int k)) (assign g _ (.int k))
      (by simpa [childCtx, hop, underBinder] using ctx.push ok hv hb (v := .int k) trivial) (.int 0)
    dsimp only
    simp only [hop, interpret, evalOp, means, eq, List.map_cons, List.map_nil, levels]
    have he (k : Int) : (t.eval σ (assign e d (.int k))).hasSort s ∧
        ev (assign g (Dag.bvarId n.args[0]!) (.int k)) (n.args.getD 1 (.int 0)) = t.eval σ (assign e d (.int k)) := by simpa [ts] using body k
    refine ⟨by rw [sr]; exact fun k => (he k).1, congrArg Value.arr (funext fun k => ?_)⟩
    rw [getSlot 0 (boundVar d .int) (by simp [eq])]
    simp only [beq_iff_eq]; exact (he k).2

  case scan =>
    obtain ⟨s, init, step, sr, eq, si, ss⟩ := hop ▸ sh
    simp only [Headers, hop, sr, Srt.elem] at hdr
    let b := Dag.bvarId n.args[0]!
    let a := Dag.bvarId n.args[1]!
    have ini := ih 2 init (by simp [eq]) e g (by simpa [childCtx, hop, underBinder] using ctx) (.int 0)
    have st (k : Int) (v : Value) (hs : v.hasSort s) :=
      ih 3 step (by simp [eq]) (assign (assign e d (.int k)) (d + 1) v)
        (assign (assign g b (.int k)) a v)
        (by
          simpa [childCtx, hop, underBinder, sr, Srt.elem]
            using (ctx.push ok hv hdr.1.1 (v := .int k) trivial).push ok hv hdr.2.1 hs)
        (.int 0)
    have run := scanExact s (init.eval σ e) (ev g (n.args.getD 2 (.int 0)))
      (fun k v => step.eval σ (assign (assign e d (.int k)) (d+1) v))
      (fun k v => ev (assign (assign g b (.int k)) a v) (n.args.getD 3 (.int 0)))
      (by simpa [si] using ini) (fun k v hs => by simpa [ss] using st k v hs)
    simp only [hop, interpret, evalOp, means, eq, List.map_cons, List.map_nil, levels]
    rw [getSlot 0 (boundVar d .int) (by simp [eq]), getSlot 1 (boundVar (d+1) s) (by simp [eq])]
    simp only [beq_iff_eq]
    exact ⟨
      by rw [sr]; exact fun k => (run k).1,
      congrArg Value.arr (funext fun k => (run k).2)
    ⟩
  case fold k =>
    obtain ⟨lo, hi, cond, val, df, eq, _, _, _, sig⟩ := hop ▸ sh
    simp only [Headers, hop] at hdr
    let b := Dag.bvarId n.args[0]!
    have loe := ih 1 lo (by simp [eq]) e g (by simpa [childCtx, hop, underBinder] using ctx) (.int 0)
    have hie := ih 2 hi (by simp [eq]) e g (by simpa [childCtx, hop, underBinder] using ctx) (.int 0)
    have dfe := ih 5 df (by simp [eq]) e g (by simpa [childCtx, hop, underBinder] using ctx) (.int 0)
    have ce (j : Int) := ih 3 cond (by simp [eq]) (assign e d (.int j)) (assign g b (.int j))
      (by simpa [childCtx, hop, underBinder] using ctx.push ok hv hdr.1 (v := .int j) trivial) (.bool false)
    have ve (j : Int) := ih 4 val (by simp [eq]) (assign e d (.int j)) (assign g b (.int j))
      (by simpa [childCtx, hop, underBinder] using ctx.push ok hv hdr.1 (v := .int j) trivial) (.int 0)
    have run := foldExact k n.srt val.sort df.sort sig (lo.eval σ e).i (hi.eval σ e).i
      (fun j => (cond.eval σ (assign e d (.int j))).b) (fun j => val.eval σ (assign e d (.int j))) (df.eval σ e)
      (fun j => (ve j).1) dfe.1
    simp only [hop, interpret, evalOp, means, eq, List.map_cons, List.map_nil, levels]
    rw [getSlot 0 (boundVar d .int) (by simp [eq]), loe.2, hie.2, dfe.2]
    simp only [beq_iff_eq]
    have cEq j := congrArg Value.b (ce j).2
    have vEq j := (ve j).2
    refine ⟨run.1, Eq.trans ?_ run.2⟩
    congr 1 <;> first | exact funext cEq | exact funext vEq

private def InputModels (ins : Inputs) (σ : Assignment) :=
  ∀ i (h : i < ins.size),
    match ins[i].1 with
    | .var lo hi | .arrVar lo hi => (σ i).hasSort ins[i].2 ∧ (σ i).inBounds lo hi
    | _ => True

private def NodeModels (ir : Dag.Ir) (σ : Assignment) :=
  ∀ i (h : i < ir.nodes.size),
    match ir.nodes[i].op with
    | .var lo hi | .arrVar lo hi => (σ i).hasSort ir.nodes[i].srt ∧ (σ i).inBounds lo hi
    | _ => True

private theorem inputModels_iff {p : Pool} {ins : Inputs} (ok : PoolOK ins p)
    (σ : Assignment)
    : NodeModels p.ir σ ↔ InputModels ins σ := by
  have atInput (i : Nat) (hi : i < ins.size) := Array.getElem?_eq_some_iff.mp (ok.inputs i hi)
  constructor
  · intro hn i hi
    obtain ⟨hb, eq⟩ := atInput i hi
    simpa only [eq] using hn i hb
  · intro hin i hi
    by_cases small : i < ins.size
    · obtain ⟨_, eq⟩ := atInput i small
      simpa only [eq] using hin i small
    · obtain ⟨b⟩ := ok.births i _ (by omega) (getElem?_pos p.ir.nodes i hi)
      have ⟨nv, na⟩ := not_input b
      split <;> grind

private theorem matchEval {p : Pool} {ins : Inputs} (ok : PoolOK ins p)
    (hv : InputsOK ins) {σ : Assignment} (hin : InputModels ins σ) {env : SortEnv}
    {d : Nat} {t : Tm} {s : Srt} (v : TmValid ins env d t s) {a : Smt.Tm}
    (m : Matches p.ir.nodes t a) {e g : Assignment} (ctx : Envs p env d e g)
    : (t.eval σ e).hasSort s ∧ dagEvalTm p.ir σ g a = t.eval σ e := by
  induction v generalizing a e g with
  | weaken _ hd hb ih =>
      exact ih m ⟨fun l r hl hr => ctx.typed l r (Nat.lt_of_lt_of_le hl hd) (hb l r hl hr),
        fun l r i hl hr => ctx.same l r i (Nat.lt_of_lt_of_le hl hd) (hb l r hl hr)⟩
  | bool | int => cases m; exact ⟨trivial, by rw [dagEvalTm]; rfl⟩
  | @ref env d i s hi hs =>
      cases m
      have H := hin i hi
      rw [dagEvalTm, ok.inputs i hi]
      rcases input_op hv i hi with ⟨lo, hi, hop⟩ | ⟨lo, hi, hop⟩ <;>
        simp only [hop] at H <;> exact ⟨hs ▸ H.1, by simp [evalOp, hop, Tm.eval]⟩
  | @app env d op s xs shape _ ih =>
      cases a with
      | int | bool => contradiction
      | ref i =>
          obtain ⟨n, hn, rfl, rfl, ma⟩ := m
          rw [dagEvalTm, hn, Tm.eval]
          apply nodeSem ok hv hn shape ma σ _ _ e g ctx
          intro j t ht e' g'; dsimp only; intro ctx' df
          obtain ⟨hj, hm⟩ := matchedOperand ma ht
          have ⟨st, eq⟩ := ih j t ht hm ctx'
          obtain ⟨hi, hnode⟩ := Array.getElem?_eq_some_iff.mp hn
          have older := pool_wf ok i hi
          rw [hnode] at older
          have before := older n.args[j] (by simp)
          have age : tmAge n.args[j] ≤ i := by
            cases ha : n.args[j] <;> simp_all [TmBelow, tmAge] <;> omega
          exact ⟨st, by simpa [Array.getD_eq_getD_getElem?, hj, age] using eq⟩

/-- Hash-consing preserves and reflects models for the same valuation of the original input IDs. -/
theorem reify_models_iff {p : Program} (v : ProgramValid p) (σ : Assignment)
    : DagIrModels (reify p) σ ↔ ProgramModels p σ := by
  rw [← final_ir]
  let q := finalPool p
  have ok : PoolOK p.inputs q := finalOK v
  have al : Align q.ir.nodes p.cmds.toList q.ir.cmds.toList := final_ir p ▸ reify_correct p
  let P (c : Command) : Prop := match c with
    | .instr _ => True
    | .require t _ => t.eval σ (fun _ => .int 0) = .bool true
  let Q (c : Dag.Cmd) : Prop := match c with
    | .instr _ => True
    | .require a _ => dagEvalTm q.ir σ (fun _ => .int 0) a = .bool true
  have cmds (hin : InputModels p.inputs σ) : (∀ c ∈ p.cmds.toList, P c) ↔ ∀ c ∈ q.ir.cmds.toList, Q c := by
    apply alignEach al
    intro c hc y cm
    cases cm with
    | instr => rfl
    | require why hm =>
        have ctx : Envs q (fun _ => none) 0 (fun _ => .int 0) (fun _ => .int 0) :=
          ⟨by simp, by simp⟩
        simp only [P, Q, (matchEval ok v.1 hin (v.2 _ why hc) hm ctx).2]
  constructor
  · intro ⟨node, req⟩
    have hin := (inputModels_iff ok σ).mp node
    exact ⟨hin, fun t why h => (cmds hin).mpr req (.require t why) h⟩
  · intro ⟨hin, req⟩
    refine ⟨(inputModels_iff ok σ).mpr hin, (cmds hin).mp ?_⟩
    intro c hc; cases c with
    | instr => trivial
    | require t why => exact req t why hc

end Consensus.MidTrace.Proofs.Reify
