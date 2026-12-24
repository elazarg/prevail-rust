// Copyright (c) Prevail Verifier contributors.
// SPDX-License-Identifier: MIT

//! Program representation and CFG construction from instruction sequences.
//!
//! Ports `src/ir/program.hpp` and `src/ir/cfg_builder.cpp`.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::rc::Rc;

use crate::cfg::graph::Cfg;
use crate::cfg::label::Label;
use crate::cfg::wto::{CycleOrLabel, Wto};
use crate::ir::assertions::get_assertions;
use crate::ir::syntax::{
    Assertion, Assume, BinOp, Call, CallKind, Condition, ConditionOp, Exit, IncrementLoopCounter,
    Instruction, InstructionSeq, LoadMapAddress, LoadMapFd, LoadPseudo, Mem, PseudoAddressKind, Un,
    UnOp, Undefined,
};
use crate::ir::unmarshal::is_tail_call_return_type;
use crate::linux::linux_platform::conformance_groups;
use crate::platform::EbpfPlatform;
use crate::spec::config::{EbpfRuntimeConfig, EbpfVerifierOptions};
use crate::spec::type_descriptors::{
    EbpfMapDescriptor, EbpfMapValueType, EbpfProgramType, ProgramInfo,
};

/// Delimiter used between stack frame components in labels.
const STACK_FRAME_DELIMITER: char = '/';

// ---------------------------------------------------------------------------
// Error type
// ---------------------------------------------------------------------------

/// Error indicating invalid control flow in an instruction sequence.
#[derive(Debug)]
pub struct InvalidControlFlow {
    pub message: String,
}

impl fmt::Display for InvalidControlFlow {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.message)
    }
}

impl std::error::Error for InvalidControlFlow {}

fn is_tail_call_helper(
    call: &Call,
    program_type: &EbpfProgramType,
    platform: &dyn EbpfPlatform,
) -> bool {
    if call.kind != CallKind::Helper {
        return false;
    }
    if !platform.is_helper_usable(call.func, program_type) {
        return false;
    }
    is_tail_call_return_type(platform.get_helper_prototype(call.func).return_type)
}

fn is_tail_call_site(
    ins: &Instruction,
    program_type: &EbpfProgramType,
    platform: &dyn EbpfPlatform,
) -> bool {
    match ins {
        Instruction::Call(call) => is_tail_call_helper(call, program_type, platform),
        // At CFG-construction time callx targets are unknown.
        // Conservatively treat callx as a potential tail-call site.
        Instruction::Callx(_) => true,
        _ => false,
    }
}

/// Why a tail call made by a function at `call_stack_depth` (1 for the entry function) is refused,
/// if it is: its callers' frames hold `EbpfRuntimeConfig::TAIL_CALL_CALLER_STACK_LIMIT` bytes of
/// stack or more.
pub(crate) fn tail_call_stack_violation(
    call_stack_depth: i32,
    runtime: &EbpfRuntimeConfig,
) -> Option<String> {
    let caller_stack = runtime.caller_stack_size(call_stack_depth);
    if caller_stack < EbpfRuntimeConfig::TAIL_CALL_CALLER_STACK_LIMIT {
        return None;
    }
    Some(format!(
        "tail call not allowed where the frames of the callers hold {caller_stack} bytes of stack \
         (must be less than {})",
        EbpfRuntimeConfig::TAIL_CALL_CALLER_STACK_LIMIT
    ))
}

/// Iterative (explicit work-stack) rather than recursive on cycle-nesting depth.
/// This runs unconditionally for every program via `pass_validate_tail_calls`,
/// so a crafted deeply-nested CFG must not be able to overflow the stack here.
fn collect_wto_labels(component: &CycleOrLabel, labels: &mut BTreeSet<Label>) {
    let mut stack = vec![component];
    while let Some(current) = stack.pop() {
        match current {
            CycleOrLabel::Label(label) => {
                labels.insert(label.clone());
            }
            CycleOrLabel::Cycle(cycle) => {
                for nested in cycle.iter() {
                    stack.push(nested);
                }
            }
        }
    }
}

/// Pass: ValidateTailCalls
/// Reads    : Program (CFG + instructions), Wto, program type, platform, runtime configuration.
/// Writes   : nothing.
/// Throws   : `InvalidControlFlow` if the reachable tail-call chain exceeds the fixed limit, or if
///            a reachable tail call is made where the callers' frames hold too much stack.
/// Notes    : Together the two limits bound the stack of a chain of tail calls. A tail call
///            replaces only the frame that makes it, so each call of the chain leaves the frames of
///            its callers on the stack: at most `TAIL_CALL_CHAIN_LIMIT` times less than
///            `TAIL_CALL_CALLER_STACK_LIMIT` bytes, on top of the `total_stack_size()` of the last
///            program. A callx is checked when its helper id is known, by the `FuncConstraint`
///            assertion.
///            Counts tail-call sites along the longest path through the reachable maximal-SCC DAG
///            so cycles do not inflate depth. Maximal SCCs are derived from WTO nesting: labels in
///            the same outermost WTO cycle are mutually reachable and form one maximal SCC.
fn pass_validate_tail_calls(
    prog: &Program,
    wto: &Wto,
    program_type: &EbpfProgramType,
    platform: &dyn EbpfPlatform,
    runtime: &EbpfRuntimeConfig,
) -> Result<(), InvalidControlFlow> {
    const TAIL_CALL_CHAIN_LIMIT: i32 = EbpfRuntimeConfig::TAIL_CALL_CHAIN_LIMIT;
    const UNINITIALIZED_DEPTH: i32 = i32::MIN;

    // WTO only covers labels reachable from entry.
    let mut reachable = BTreeSet::new();
    for component in wto.iter() {
        collect_wto_labels(component, &mut reachable);
    }

    // Partition reachable labels by maximal SCC representative:
    // outermost WTO cycle head, or the label itself if not in a cycle.
    let mut maximal_scc_of: BTreeMap<Label, Label> = BTreeMap::new();
    let mut maximal_scc_ids = BTreeSet::new();
    for label in &reachable {
        let scc_id = wto
            .nesting(label)
            .outermost_head()
            .unwrap_or_else(|| label.clone());
        maximal_scc_of.insert(label.clone(), scc_id.clone());
        maximal_scc_ids.insert(scc_id);
    }

    let mut tail_sites_per_scc: BTreeMap<Label, i32> = BTreeMap::new();
    let mut representative_tail_label: BTreeMap<Label, Option<Label>> = BTreeMap::new();
    let mut dag_successors: BTreeMap<Label, BTreeSet<Label>> = BTreeMap::new();
    let mut indegree: BTreeMap<Label, i32> = BTreeMap::new();

    for scc_id in &maximal_scc_ids {
        tail_sites_per_scc.insert(scc_id.clone(), 0);
        representative_tail_label.insert(scc_id.clone(), None);
        dag_successors.insert(scc_id.clone(), BTreeSet::new());
        indegree.insert(scc_id.clone(), 0);
    }

    for label in &reachable {
        let src_scc = maximal_scc_of
            .get(label)
            .expect("reachable label missing SCC");

        if is_tail_call_site(prog.instruction_at(label), program_type, platform) {
            if matches!(prog.instruction_at(label), Instruction::Call(_))
                && let Some(violation) =
                    tail_call_stack_violation(label.call_stack_depth(), runtime)
            {
                return Err(InvalidControlFlow {
                    message: format!("{violation} (at {label})"),
                });
            }
            *tail_sites_per_scc
                .get_mut(src_scc)
                .expect("missing SCC tail count") += 1;
            let representative = representative_tail_label
                .get_mut(src_scc)
                .expect("missing SCC representative");
            if representative.is_none() {
                *representative = Some(label.clone());
            }
        }

        for child in prog.cfg().children_of(label) {
            if !reachable.contains(child) {
                continue;
            }
            let dst_scc = maximal_scc_of
                .get(child)
                .expect("reachable child missing SCC");
            if src_scc != dst_scc {
                let inserted = dag_successors
                    .get_mut(src_scc)
                    .expect("missing SCC successors")
                    .insert(dst_scc.clone());
                if inserted {
                    *indegree.get_mut(dst_scc).expect("missing SCC indegree") += 1;
                }
            }
        }
    }

    let indegree_for_sources = indegree.clone();
    let mut topo_order = Vec::with_capacity(maximal_scc_ids.len());
    for scc_id in &maximal_scc_ids {
        if *indegree.get(scc_id).expect("missing SCC indegree") == 0 {
            topo_order.push(scc_id.clone());
        }
    }

    let mut index = 0;
    while index < topo_order.len() {
        let scc_id = topo_order[index].clone();
        index += 1;
        let successors: Vec<Label> = dag_successors
            .get(&scc_id)
            .expect("missing SCC successors")
            .iter()
            .cloned()
            .collect();
        for succ in &successors {
            let entry = indegree.get_mut(succ).expect("missing SCC indegree");
            *entry -= 1;
            if *entry == 0 {
                topo_order.push(succ.clone());
            }
        }
    }

    if topo_order.len() != maximal_scc_ids.len() {
        return Err(InvalidControlFlow {
            message: "WTO-derived SCC graph must be acyclic".to_string(),
        });
    }

    let mut max_tail_depth: BTreeMap<Label, i32> = BTreeMap::new();
    let mut depth_label: BTreeMap<Label, Option<Label>> = BTreeMap::new();
    for scc_id in &maximal_scc_ids {
        max_tail_depth.insert(scc_id.clone(), UNINITIALIZED_DEPTH);
        depth_label.insert(scc_id.clone(), None);
        if *indegree_for_sources
            .get(scc_id)
            .expect("missing SCC indegree source")
            == 0
        {
            max_tail_depth.insert(
                scc_id.clone(),
                *tail_sites_per_scc
                    .get(scc_id)
                    .expect("missing SCC tail count source"),
            );
            depth_label.insert(
                scc_id.clone(),
                representative_tail_label
                    .get(scc_id)
                    .expect("missing SCC representative source")
                    .clone(),
            );
        }
    }

    for scc_id in &topo_order {
        let current_depth = *max_tail_depth.get(scc_id).expect("missing SCC max depth");
        if current_depth == UNINITIALIZED_DEPTH {
            continue;
        }
        if current_depth > TAIL_CALL_CHAIN_LIMIT {
            let at = depth_label
                .get(scc_id)
                .and_then(|x| x.clone())
                .unwrap_or_else(|| scc_id.clone());
            return Err(InvalidControlFlow {
                message: format!("tail call chain depth exceeds {TAIL_CALL_CHAIN_LIMIT} (at {at})"),
            });
        }

        let successors: Vec<Label> = dag_successors
            .get(scc_id)
            .expect("missing SCC successors")
            .iter()
            .cloned()
            .collect();
        for succ in &successors {
            let candidate_depth = current_depth
                + tail_sites_per_scc
                    .get(succ)
                    .expect("missing SCC tail count successor");
            let succ_depth = *max_tail_depth
                .get(succ)
                .expect("missing SCC successor max depth");
            if candidate_depth > succ_depth {
                max_tail_depth.insert(succ.clone(), candidate_depth);
                let representative = representative_tail_label
                    .get(succ)
                    .expect("missing SCC successor representative")
                    .clone();
                if representative.is_some() {
                    depth_label.insert(succ.clone(), representative);
                } else {
                    depth_label.insert(
                        succ.clone(),
                        depth_label
                            .get(scc_id)
                            .expect("missing SCC depth label")
                            .clone(),
                    );
                }
            }
        }
    }

    Ok(())
}

// ---------------------------------------------------------------------------
// Program
// ---------------------------------------------------------------------------

/// A verified-ready eBPF program: instructions indexed by label, with a CFG
/// and pre-computed assertions.
pub struct Program {
    /// Map from label to the instruction at that label.
    instructions: BTreeMap<Label, Instruction>,
    /// Cached assertions for each label.
    assertions: BTreeMap<Label, Vec<Assertion>>,
    /// Control-flow graph over labels.
    cfg: Cfg,
    /// Valid top-level instruction labels usable as callback entries via
    /// PTR_TO_FUNC. Populated by `from_sequence` from the CFG.
    callback_target_labels: BTreeSet<i32>,
    /// Subset of `callback_target_labels` whose body can reach a top-level Exit.
    callback_targets_with_exit: BTreeSet<i32>,
}

impl crate::fwd_analyzer::Program for Program {
    fn cfg(&self) -> &Cfg {
        &self.cfg
    }
    fn instruction_at(&self, label: &Label) -> &Instruction {
        self.instruction_at(label)
    }
    fn assertions_at(&self, label: &Label) -> &[Assertion] {
        self.assertions_at(label)
    }
}

impl Program {
    /// Returns a reference to the control-flow graph.
    pub(crate) fn cfg(&self) -> &Cfg {
        &self.cfg
    }

    /// Returns a reference to the instruction map.
    pub fn instructions(&self) -> &BTreeMap<Label, Instruction> {
        &self.instructions
    }

    /// Returns an iterator over all labels in the CFG (including entry and exit).
    pub fn labels(&self) -> impl Iterator<Item = &Label> {
        self.cfg.labels()
    }

    /// Returns a reference to the instruction at the given label.
    ///
    /// Panics if the label is not found in the CFG.
    pub fn instruction_at(&self, label: &Label) -> &Instruction {
        self.instructions
            .get(label)
            .unwrap_or_else(|| panic!("Label {label} not found in the CFG"))
    }

    /// Returns a mutable reference to the instruction at the given label.
    ///
    /// Panics if the label is not found in the CFG.
    pub(crate) fn instruction_at_mut(&mut self, label: &Label) -> &mut Instruction {
        self.instructions
            .get_mut(label)
            .unwrap_or_else(|| panic!("Label {label} not found in the CFG"))
    }

    /// Returns the assertions at the given label.
    ///
    /// Panics if the label is not found in the CFG.
    pub fn assertions_at(&self, label: &Label) -> &[Assertion] {
        self.assertions
            .get(label)
            .unwrap_or_else(|| panic!("Label {label} not found in the CFG"))
    }

    /// Top-level instruction labels usable as callback entries via PTR_TO_FUNC.
    pub(crate) fn callback_target_labels(&self) -> &BTreeSet<i32> {
        &self.callback_target_labels
    }

    /// Subset of `callback_target_labels` whose body can reach a top-level Exit.
    pub(crate) fn callback_targets_with_exit(&self) -> &BTreeSet<i32> {
        &self.callback_targets_with_exit
    }

    /// Build a `Program` from an instruction sequence.
    ///
    /// `from_sequence` reads as orchestration: each soundness-relevant
    /// transformation is its own `pass_*` function with a documented
    /// Reads / Writes / Throws / Invariant header. Ordering between passes
    /// is encoded by the call sequence below — and, where load-bearing,
    /// by debug-asserts inside the passes themselves.
    pub fn from_sequence(
        inst_seq: &InstructionSeq,
        info: &ProgramInfo,
        platform: &dyn EbpfPlatform,
        options: &EbpfVerifierOptions,
    ) -> Result<Program, InvalidControlFlow> {
        options
            .validate()
            .map_err(|message| InvalidControlFlow { message })?;

        pass_validate_instruction_support(inst_seq, info, platform)?;
        let resolved_kfunc_calls = pass_resolve_kfunc_calls(inst_seq, info, platform)?;
        let lowered_pseudo_loads = pass_lower_pseudo_loads(inst_seq, info)?;
        pass_validate_one_per_program_maps(inst_seq, &lowered_pseudo_loads, info, platform)?;

        let mut builder = CfgBuilder::new();
        pass_populate_nodes(
            &mut builder,
            inst_seq,
            &resolved_kfunc_calls,
            &lowered_pseudo_loads,
        );
        pass_validate_control_flow_targets(&builder, inst_seq)?;
        pass_connect_edges(&mut builder, inst_seq, options.must_have_exit)?;
        pass_inline_local_calls(
            &mut builder,
            inst_seq,
            &info.program_type,
            platform,
            &options.runtime,
        )?;

        // Fails if loops nest deeper than max_loop_nesting_depth.
        let wto =
            Wto::new(&builder.prog.cfg, options.runtime.max_loop_nesting_depth).map_err(|err| {
                InvalidControlFlow {
                    message: err.to_string(),
                }
            })?;
        pass_validate_tail_calls(
            &builder.prog,
            &wto,
            &info.program_type,
            platform,
            &options.runtime,
        )?;
        pass_compute_callback_metadata(&mut builder.prog);
        if options.runtime.check_for_termination {
            pass_insert_termination_counters(&mut builder, &wto);
        }
        pass_extract_assertions(&mut builder, info, &options.runtime);

        Ok(builder.prog)
    }
}

// ---------------------------------------------------------------------------
// Preparation passes
//
// Each pass below carries a Reads / Writes / Throws / Invariant header. The
// invariant lines call out ordering constraints between passes; debug-asserts
// inside the passes guard the cases where mis-sequencing would silently
// produce wrong CFG shape rather than fail loudly.
// ---------------------------------------------------------------------------

/// Pass: ValidateInstructionSupport
/// Reads    : instruction sequence, platform conformance groups (via `info`).
/// Writes   : nothing.
/// Throws   : `InvalidControlFlow` on any instruction the platform cannot run.
/// Invariant: must run before CFG construction; later passes assume every
///            instruction has been vetted here.
fn pass_validate_instruction_support(
    insts: &InstructionSeq,
    info: &ProgramInfo,
    platform: &dyn EbpfPlatform,
) -> Result<(), InvalidControlFlow> {
    for (label, inst, _) in insts {
        if let Some(reason) = check_instruction_feature_support(inst, info, platform) {
            return Err(InvalidControlFlow {
                message: match reason.kind {
                    RejectKind::Capability => format!("rejected: {} (at {})", reason.detail, label),
                    RejectKind::NotImplemented => {
                        format!("not implemented: {} (at {})", reason.detail, label)
                    }
                },
            });
        }
    }
    Ok(())
}

/// Pass: ResolveKfuncCalls
/// Reads    : instruction sequence, platform kfunc resolver.
/// Writes   : returns a `Label -> Call` map for every `CallBtf` in the sequence.
/// Throws   : `InvalidControlFlow` if any `CallBtf` cannot be resolved for this
///            platform.
/// Invariant: `pass_populate_nodes` consults this map to replace `CallBtf` with
///            the resolved `Call`.
fn pass_resolve_kfunc_calls(
    insts: &InstructionSeq,
    info: &ProgramInfo,
    platform: &dyn EbpfPlatform,
) -> Result<ResolvedKfuncCalls, InvalidControlFlow> {
    let mut resolved = ResolvedKfuncCalls::new();
    for (label, inst, _) in insts {
        if let Instruction::CallBtf(call_btf) = inst {
            let mut call = platform
                .resolve_kfunc_call(call_btf.btf_id, call_btf.module, info)
                .map_err(|why_not| InvalidControlFlow {
                    message: format!("not implemented: {why_not} (at {label})"),
                })?;
            // The lowered Call's identity is the pre-resolution (btf_id, module)
            // pair plus the fixed CallKind::Kfunc tag; stamp those from the source
            // CallBtf rather than trusting the resolver, so two kfuncs sharing a
            // BTF id across modules remain distinguishable in the lowered IR.
            call.func = call_btf.btf_id;
            call.kind = CallKind::Kfunc;
            call.module = call_btf.module;
            resolved.insert(label.clone(), call);
        }
    }
    Ok(resolved)
}

/// Pass: LowerPseudoLoads
/// Reads    : instruction sequence, program info (`map_descriptors`).
/// Writes   : returns a `Label -> Instruction` map with the concrete replacement
///            for every `LoadPseudo` that is lowered. `CodeAddr`, `FuncAddr` and
///            `ExternAddr` `LoadPseudo` instructions are intentionally excluded so
///            they remain observable to the abstract transformer (which types them
///            as `T_FUNC`, and as an unknown number); every other kind is replaced.
/// Throws   : `InvalidControlFlow` if a `MapByIdx` / `MapValueByIdx` references
///            an out-of-range map descriptor.
/// Invariant: `pass_populate_nodes` consults this map to substitute `LoadPseudo`
///            with its lowered form while inserting CFG nodes.
fn pass_lower_pseudo_loads(
    insts: &InstructionSeq,
    info: &ProgramInfo,
) -> Result<LoweredPseudoLoads, InvalidControlFlow> {
    let mut lowered = LoweredPseudoLoads::new();
    for (label, inst, _) in insts {
        if let Instruction::LoadPseudo(pseudo) = inst
            && !matches!(
                pseudo.addr.kind,
                PseudoAddressKind::CodeAddr
                    | PseudoAddressKind::FuncAddr
                    | PseudoAddressKind::ExternAddr
            )
        {
            lowered.insert(label.clone(), resolve_pseudo_load(pseudo, info)?);
        }
    }
    Ok(lowered)
}

/// Pass: ValidateOnePerProgramMaps
/// Reads    : lowered instruction sequence, program info (`map_descriptors`), platform map types.
/// Writes   : nothing.
/// Throws   : `InvalidControlFlow` if the program references two different maps of a type the
///            platform marks `one_per_program`, or a map of maps whose inner map has such a type.
/// Notes    : A program is bound to one map of such a type (Linux cgroup storage), and a helper
///            taking a map of that type (bpf_get_local_storage) reaches the bound map's storage
///            whichever map it is passed, while the analysis sizes the result by the map passed.
///            The two agree only when the program names a single map of the type, and names it
///            directly: a lookup in a map of maps yields the inner map without binding it.
///            The references counted are this program's own; the descriptor table is shared by
///            all programs of an ELF object, which may each use a different map.
fn pass_validate_one_per_program_maps(
    insts: &InstructionSeq,
    lowered_pseudo_loads: &LoweredPseudoLoads,
    info: &ProgramInfo,
    platform: &dyn EbpfPlatform,
) -> Result<(), InvalidControlFlow> {
    let find_descriptor = |mapfd: i32| -> Option<&EbpfMapDescriptor> {
        info.map_descriptors.iter().find(|m| m.original_fd == mapfd)
    };
    let mut bound_fd_of_type: BTreeMap<u32, i32> = BTreeMap::new();
    for (label, original, _) in insts {
        let mapfd = match lowered_pseudo_loads.get(label).unwrap_or(original) {
            Instruction::LoadMapFd(load_fd) => load_fd.mapfd,
            Instruction::LoadMapAddress(load_address) => load_address.mapfd,
            _ => continue,
        };
        let Some(mut desc) = find_descriptor(mapfd) else {
            continue;
        };
        let mut map_type = platform.get_map_type(desc.map_type);
        if map_type.one_per_program
            && *bound_fd_of_type.entry(desc.map_type).or_insert(mapfd) != mapfd
        {
            return Err(InvalidControlFlow {
                message: format!(
                    "rejected: only one map of type {} is allowed per program (at {label})",
                    map_type.name
                ),
            });
        }
        // Inner maps may nest, and a crafted table may make them cyclic.
        let mut seen = BTreeSet::from([mapfd]);
        while map_type.value_type == EbpfMapValueType::Map && seen.insert(desc.inner_map_fd) {
            let Some(inner) = find_descriptor(desc.inner_map_fd) else {
                break;
            };
            desc = inner;
            map_type = platform.get_map_type(desc.map_type);
            if map_type.one_per_program {
                return Err(InvalidControlFlow {
                    message: format!(
                        "rejected: map of type {} cannot be an inner map (at {label})",
                        map_type.name
                    ),
                });
            }
        }
    }
    Ok(())
}

/// Pass: PopulateNodes (BuildInitialCfg, populate step).
/// Reads    : instruction sequence, resolved-kfunc map, lowered-pseudo-load map.
/// Writes   : inserts one CFG node per live instruction into `builder` (labels +
///            instructions). `CallBtf` is replaced with the resolved `Call`;
///            `LoadPseudo` other than `CodeAddr`, `FuncAddr` and `ExternAddr` is
///            replaced with its lowered form;
///            every other instruction is inserted verbatim.
/// Invariant: `pass_validate_instruction_support`, `pass_resolve_kfunc_calls`,
///            and `pass_lower_pseudo_loads` have been applied on the same
///            instruction sequence.
fn pass_populate_nodes(
    builder: &mut CfgBuilder,
    insts: &InstructionSeq,
    resolved_kfunc_calls: &ResolvedKfuncCalls,
    lowered_pseudo_loads: &LoweredPseudoLoads,
) {
    for (label, inst, _) in insts {
        if matches!(inst, Instruction::Undefined(_)) {
            continue;
        }
        if matches!(inst, Instruction::CallBtf(_)) {
            let call = resolved_kfunc_calls
                .get(label)
                .expect("internal error: missing validated kfunc resolution")
                .clone();
            builder.insert(label.clone(), Instruction::Call(call));
            continue;
        }
        if let Some(lowered) = lowered_pseudo_loads.get(label) {
            builder.insert(label.clone(), lowered.clone());
            continue;
        }
        builder.insert(label.clone(), inst.clone());
    }
}

/// Pass: ValidateControlFlowTargets.
/// Reads    : instruction sequence and the populated CFG nodes.
/// Throws   : `InvalidControlFlow` if a jump or local-call target does not
///            resolve to a populated instruction node — for instance a target
///            that lands on the second slot of a wide `lddw` instruction, which
///            passes the unmarshal in-bounds check but is not an instruction
///            boundary.
/// Invariant: `pass_populate_nodes` has run, so every real instruction (and the
///            entry/exit nodes) is present in the CFG.
fn pass_validate_control_flow_targets(
    builder: &CfgBuilder,
    inst_seq: &InstructionSeq,
) -> Result<(), InvalidControlFlow> {
    for (label, inst, _) in inst_seq {
        let target = match inst {
            Instruction::Jmp(jmp) => &jmp.target,
            Instruction::CallLocal(call) => &call.target,
            _ => continue,
        };
        if !builder.prog.cfg.contains(target) {
            return Err(InvalidControlFlow {
                message: format!(
                    "control-flow target {target} at {label} is not an instruction boundary"
                ),
            });
        }
    }
    Ok(())
}

/// Pass: ConnectEdges (BuildInitialCfg, connect step; also performs
///       InsertAssumeEdges).
/// Reads    : instruction sequence, `must_have_exit` flag.
/// Writes   : CFG edges from entry, and for every populated node to its
///            successors. Conditional `Jmp` instructions are materialised as
///            two synthetic Assume jump-labels (`insert_jump`) carrying the
///            positive and negated conditions.
/// Throws   : `InvalidControlFlow` on empty sequence, fallthrough past the
///            final instruction, or a jump whose target label is not in the CFG.
/// Invariant: `pass_populate_nodes` has been applied (all nodes exist before
///            edges are added).
fn pass_connect_edges(
    builder: &mut CfgBuilder,
    insts: &InstructionSeq,
    must_have_exit: bool,
) -> Result<(), InvalidControlFlow> {
    if insts.is_empty() {
        return Err(InvalidControlFlow {
            message: "empty instruction sequence".to_string(),
        });
    }
    // Ordering check: pass_populate_nodes must run first so the entry's target
    // already exists (unless it is an Undefined slot — which we do not insert).
    debug_assert!(
        matches!(insts[0].1, Instruction::Undefined(_)) || builder.prog.cfg.contains(&insts[0].0)
    );

    let first_label = &insts[0].0;
    builder.add_child(&Label::entry(), first_label);

    for i in 0..insts.len() {
        let (label, inst, _) = &insts[i];

        if matches!(inst, Instruction::Undefined(_)) {
            continue;
        }

        let fallthrough = if i + 1 < insts.len() {
            insts[i + 1].0.clone()
        } else {
            if has_fall(inst) && must_have_exit {
                return Err(InvalidControlFlow {
                    message: "fallthrough in last instruction".to_string(),
                });
            }
            Label::exit()
        };

        if let Instruction::Jmp(jmp) = inst
            && let Some(cond) = &jmp.cond
        {
            // Conditional jump.
            let target_label = &jmp.target;
            if *target_label == fallthrough {
                builder.add_child(label, &fallthrough);
            } else {
                if !builder.prog.cfg.contains(target_label) {
                    return Err(InvalidControlFlow {
                        message: format!("jump to undefined label {target_label}"),
                    });
                }
                builder.insert_jump(
                    label,
                    target_label,
                    Instruction::Assume(Assume {
                        cond: cond.clone(),
                        is_implicit: true,
                    }),
                );
                builder.insert_jump(
                    label,
                    &fallthrough,
                    Instruction::Assume(Assume {
                        cond: reverse_condition(cond),
                        is_implicit: true,
                    }),
                );
            }
        } else if let Instruction::Jmp(jmp) = inst {
            builder.add_child(label, &jmp.target);
        } else if has_fall(inst) {
            builder.add_child(label, &fallthrough);
        }

        if matches!(inst, Instruction::Exit(_)) {
            builder.add_child(label, &Label::exit());
        }
    }
    Ok(())
}

/// Pass: InlineLocalCalls
/// Reads    : instruction sequence, `max_call_stack_frames` and `max_inlined_calls` bounds.
/// Writes   : for every `CallLocal` in the sequence, clones the callee region
///            into the CFG under a unique stack-frame prefix. Recurses into
///            nested calls. Every cloned tail-call site also gets a synthetic
///            Exit back to the caller, for the case where the tail call succeeds.
/// Throws   : `InvalidControlFlow` on illegal recursion or exceeding the
///            call-stack frame or inlined-call bound.
/// Invariant: `pass_connect_edges` has been applied — inlining walks the children
///            it connected, as they were before this pass, so the result does not
///            depend on the order in which call sites are expanded. Restricted to
///            callees that are reachable after edge connection, which is why this
///            runs as a separate pass rather than during population.
fn pass_inline_local_calls(
    builder: &mut CfgBuilder,
    insts: &InstructionSeq,
    program_type: &EbpfProgramType,
    platform: &dyn EbpfPlatform,
    runtime: &EbpfRuntimeConfig,
) -> Result<(), InvalidControlFlow> {
    debug_assert!(
        insts.is_empty() || !builder.prog.cfg.children_of(&Label::entry()).is_empty(),
        "pass_connect_edges must run before pass_inline_local_calls"
    );
    let context = InlineContext {
        original_cfg: builder.prog.cfg.clone(),
        program_type,
        platform,
        runtime,
    };
    for (label, inst, _) in insts {
        if let Instruction::CallLocal(call_local) = inst {
            add_cfg_nodes(
                builder,
                &context,
                label,
                &call_local.target,
                BTreeSet::new(),
            )?;
        }
    }
    Ok(())
}

/// Pass: ComputeCallbackMetadata
/// Reads    : Program (CFG + instructions).
/// Writes   : `prog.callback_target_labels` (top-level concrete-instruction
///            labels eligible as `PTR_TO_FUNC` targets) and
///            `prog.callback_targets_with_exit` (subset whose body can reach a
///            top-level Exit).
/// Notes    : Excludes `Label::entry`/`Label::exit`, synthetic jump labels,
///            labels under an inlined stack-frame prefix, and Exit instructions
///            themselves.
fn pass_compute_callback_metadata(prog: &mut Program) {
    let mut callback_target_labels = BTreeSet::new();
    for label in prog.labels() {
        if *label == Label::entry()
            || *label == Label::exit()
            || label.isjump()
            || !label.stack_frame_prefix.is_empty()
        {
            continue;
        }
        if matches!(prog.instruction_at(label), Instruction::Exit(_)) {
            continue;
        }
        callback_target_labels.insert(label.from);
    }

    // A label reaches a top-level Exit iff it is found by one backward traversal from Label::exit
    // and every top-level Exit instruction. Computing this once for the whole CFG keeps the pass
    // linear; a forward search per candidate label would be quadratic in program size.
    let mut reaches_top_level_exit = BTreeSet::new();
    let mut worklist = vec![Label::exit()];
    worklist.extend(
        prog.labels()
            .filter(|label| {
                **label != Label::entry()
                    && **label != Label::exit()
                    && label.stack_frame_prefix.is_empty()
                    && matches!(prog.instruction_at(label), Instruction::Exit(_))
            })
            .cloned(),
    );
    while let Some(label) = worklist.pop() {
        if !reaches_top_level_exit.insert(label.clone()) {
            continue;
        }
        worklist.extend(prog.cfg().parents_of(&label).iter().cloned());
    }
    let callback_targets_with_exit = callback_target_labels
        .iter()
        .copied()
        .filter(|&label_num| reaches_top_level_exit.contains(&Label::new(label_num)))
        .collect();
    prog.callback_target_labels = callback_target_labels;
    prog.callback_targets_with_exit = callback_targets_with_exit;
}

/// Pass: InsertTerminationCounters
/// Reads    : WTO of the current CFG.
/// Writes   : inserts an `IncrementLoopCounter` instruction immediately after
///            every loop head identified by WTO. These counters are the natural
///            locations for the bounded-loop-count check.
/// Invariant: only invoked when `runtime.check_for_termination` is set.
fn pass_insert_termination_counters(builder: &mut CfgBuilder, wto: &Wto) {
    let mut loop_heads = Vec::new();
    wto.for_each_loop_head(&mut |label| loop_heads.push(label.clone()));
    for label in loop_heads {
        let counter_label = Label::make_increment_counter(&label);
        let ins = Instruction::IncrementLoopCounter(IncrementLoopCounter {
            name: label.clone(),
        });
        builder.insert_after(&label, counter_label, ins);
    }
}

/// Pass: ExtractAssertions
/// Reads    : Program (CFG + instructions), `ProgramInfo`, runtime config.
/// Writes   : annotates every CFG label with the assertions that must hold
///            before its instruction, via `builder.set_assertions`.
/// Invariant: must run last — assertions reference the final CFG shape, so
///            any pass that adds nodes (e.g. `pass_insert_termination_counters`)
///            must run first.
fn pass_extract_assertions(
    builder: &mut CfgBuilder,
    info: &ProgramInfo,
    runtime: &EbpfRuntimeConfig,
) {
    let labels: Vec<Label> = builder.prog.cfg.labels().cloned().collect();
    for label in &labels {
        let ins = builder.prog.instruction_at(label);
        let assertions = get_assertions(ins, info, runtime, &Some(label.clone()));
        builder.set_assertions(label, assertions);
    }
}

// ---------------------------------------------------------------------------
// CfgBuilder — private construction helper
// ---------------------------------------------------------------------------

/// Builder for constructing a `Program` from an instruction sequence.
///
/// Wraps a `Program` under construction and provides mutation methods
/// that keep the CFG, instruction map, and assertion map in sync.
struct CfgBuilder {
    prog: Program,
    /// Number of local call instances inlined so far, checked against `max_inlined_calls`.
    inlined_calls: i32,
}

impl CfgBuilder {
    /// Create a new builder with an empty program (entry + exit only).
    fn new() -> Self {
        let mut instructions = BTreeMap::new();
        instructions.insert(
            Label::entry(),
            Instruction::Undefined(Undefined { opcode: 0 }),
        );
        instructions.insert(
            Label::exit(),
            Instruction::Undefined(Undefined { opcode: 0 }),
        );

        let mut assertions = BTreeMap::new();
        assertions.insert(Label::entry(), Vec::new());
        assertions.insert(Label::exit(), Vec::new());

        CfgBuilder {
            prog: Program {
                instructions,
                assertions,
                cfg: Cfg::new(),
                callback_target_labels: BTreeSet::new(),
                callback_targets_with_exit: BTreeSet::new(),
            },
            inlined_calls: 0,
        }
    }

    /// Insert a new label with its instruction. Panics if the label already exists.
    fn insert(&mut self, label: Label, ins: Instruction) {
        if self.prog.cfg.contains(&label) {
            panic!("Label {label} already exists");
        }
        self.prog.cfg.insert(label.clone());
        self.prog.instructions.insert(label, ins);
    }

    /// Insert a new label after `prev_label`, splicing it into all of prev's
    /// outgoing edges: prev -> new_label -> (all former children of prev).
    fn insert_after(&mut self, prev_label: &Label, new_label: Label, ins: Instruction) {
        assert_ne!(
            *prev_label, new_label,
            "Cannot insert after the same label {new_label}"
        );
        self.prog.instructions.insert(new_label.clone(), ins);
        self.prog.cfg.insert_after(prev_label, new_label);
    }

    /// Insert a jump label on the edge from `from` to `to`, with the given
    /// instruction (typically an `Assume`). Returns the new jump label.
    fn insert_jump(&mut self, from: &Label, to: &Label, ins: Instruction) -> Label {
        let jump_label = Label::make_jump(from, to);
        if self.prog.cfg.contains(&jump_label) {
            panic!("Jump label {jump_label} already exists");
        }
        self.insert(jump_label.clone(), ins);
        self.add_child(from, &jump_label);
        self.add_child(&jump_label, to);
        jump_label
    }

    /// Add a directed edge from `a` to `b`.
    fn add_child(&mut self, a: &Label, b: &Label) {
        self.prog.cfg.add_child(a, b);
    }

    /// Remove a directed edge from `a` to `b`.
    fn remove_child(&mut self, a: &Label, b: &Label) {
        self.prog.cfg.remove_child(a, b);
    }

    /// Set the assertions for a given label. Panics if the label is not in the CFG.
    fn set_assertions(&mut self, label: &Label, assertions: Vec<Assertion>) {
        if !self.prog.cfg.contains(label) {
            panic!("Label {label} not found in the CFG");
        }
        self.prog.assertions.insert(label.clone(), assertions);
    }
}

// ---------------------------------------------------------------------------
// Free functions: condition reversal, fall-through detection
// ---------------------------------------------------------------------------

/// Get the inverse of a comparison operator.
pub(crate) fn reverse_op(op: ConditionOp) -> ConditionOp {
    match op {
        ConditionOp::EQ => ConditionOp::NE,
        ConditionOp::NE => ConditionOp::EQ,

        ConditionOp::GE => ConditionOp::LT,
        ConditionOp::LT => ConditionOp::GE,

        ConditionOp::SGE => ConditionOp::SLT,
        ConditionOp::SLT => ConditionOp::SGE,

        ConditionOp::LE => ConditionOp::GT,
        ConditionOp::GT => ConditionOp::LE,

        ConditionOp::SLE => ConditionOp::SGT,
        ConditionOp::SGT => ConditionOp::SLE,

        ConditionOp::SET => ConditionOp::NSET,
        ConditionOp::NSET => ConditionOp::SET,
    }
}

/// Get the inverse of a full condition (flips the operator, keeps operands).
pub(crate) fn reverse_condition(cond: &Condition) -> Condition {
    Condition {
        op: reverse_op(cond.op),
        left: cond.left,
        right: cond.right,
        is64: cond.is64,
    }
}

/// Returns true if the instruction falls through to the next instruction
/// (i.e., it is not a terminator like `Exit` or an unconditional `Jmp`).
pub(crate) fn has_fall(ins: &Instruction) -> bool {
    match ins {
        Instruction::Exit(_) => false,
        Instruction::Jmp(jmp) => {
            // Unconditional jump does not fall through; conditional jump does.
            jmp.cond.is_some()
        }
        _ => true,
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum RejectKind {
    Capability,
    NotImplemented,
}

#[derive(Clone, Debug)]
struct RejectionReason {
    kind: RejectKind,
    detail: String,
}

fn supports(groups: u32, group: u32) -> bool {
    (groups & group) == group
}

fn un_requires_base64(un: &Un) -> bool {
    matches!(un.op, UnOp::BE64 | UnOp::LE64 | UnOp::SWAP64)
}

/// Check that a conformance group pair (64-bit and 32-bit variants) is supported,
/// selecting the variant based on `need_64`. Returns a rejection reason if not supported.
fn require_group_pair(
    groups: u32,
    need_64: bool,
    group_64: u32,
    name_64: &str,
    group_32: u32,
    name_32: &str,
) -> Option<RejectionReason> {
    let (group, name) = if need_64 {
        (group_64, name_64)
    } else {
        (group_32, name_32)
    };
    if !supports(groups, group) {
        Some(RejectionReason {
            kind: RejectKind::Capability,
            detail: format!("requires conformance group {name}"),
        })
    } else {
        None
    }
}

fn require_base(groups: u32, need_64: bool) -> Option<RejectionReason> {
    require_group_pair(
        groups,
        need_64,
        conformance_groups::BASE64,
        "base64",
        conformance_groups::BASE32,
        "base32",
    )
}

/// The descriptor of the map whose fd or value address the instruction loads, or `None` if it loads
/// none. A map index out of range also gives `None`; `pass_lower_pseudo_loads` rejects it.
fn loaded_map<'a>(ins: &Instruction, info: &'a ProgramInfo) -> Option<&'a EbpfMapDescriptor> {
    let find_descriptor = |mapfd: i32| {
        info.map_descriptors
            .iter()
            .find(move |m| m.original_fd == mapfd)
    };
    match ins {
        Instruction::LoadMapFd(p) => find_descriptor(p.mapfd),
        Instruction::LoadMapAddress(p) => find_descriptor(p.mapfd),
        Instruction::LoadPseudo(p)
            if matches!(
                p.addr.kind,
                PseudoAddressKind::MapByIdx | PseudoAddressKind::MapValueByIdx
            ) =>
        {
            info.map_descriptors.get(usize::try_from(p.addr.imm).ok()?)
        }
        _ => None,
    }
}

fn check_instruction_feature_support(
    ins: &Instruction,
    info: &ProgramInfo,
    platform: &dyn EbpfPlatform,
) -> Option<RejectionReason> {
    let reject_capability = |detail: &str| RejectionReason {
        kind: RejectKind::Capability,
        detail: detail.to_string(),
    };
    let groups = info.supported_conformance_groups;

    if let Instruction::Call(call) = ins
        && !call.is_supported
    {
        return Some(reject_capability(
            call.unsupported_reason.to_string().as_str(),
        ));
    }
    if matches!(ins, Instruction::Callx(_)) && !supports(groups, conformance_groups::CALLX) {
        return Some(reject_capability("requires conformance group callx"));
    }
    if (matches!(ins, Instruction::Call(_))
        || matches!(ins, Instruction::CallLocal(_))
        || matches!(ins, Instruction::Callx(_))
        || matches!(ins, Instruction::CallBtf(_))
        || matches!(ins, Instruction::Exit(_)))
        && !supports(groups, conformance_groups::BASE32)
    {
        return Some(reject_capability("requires conformance group base32"));
    }
    if let Instruction::Bin(bin) = ins {
        if let r @ Some(_) = require_base(groups, bin.is64) {
            return r;
        }
        if matches!(
            bin.op,
            BinOp::MUL | BinOp::UDIV | BinOp::UMOD | BinOp::SDIV | BinOp::SMOD
        ) && let r @ Some(_) = require_group_pair(
            groups,
            bin.is64,
            conformance_groups::DIVMUL64,
            "divmul64",
            conformance_groups::DIVMUL32,
            "divmul32",
        ) {
            return r;
        }
    }
    if let Instruction::Un(un) = ins
        && let r @ Some(_) = require_base(groups, un.is64 || un_requires_base64(un))
    {
        return r;
    }
    if let Instruction::Jmp(jmp) = ins {
        let need_base64 = jmp.cond.as_ref().is_some_and(|c| c.is64);
        if let r @ Some(_) = require_base(groups, need_base64) {
            return r;
        }
    }
    if let Instruction::LoadPseudo(lp) = ins {
        if !supports(groups, conformance_groups::BASE64) {
            return Some(reject_capability("requires conformance group base64"));
        }
        match lp.addr.kind {
            // imm is a variable id, not the address the instruction loads, and the platform
            // has no hook that describes the variable behind an id. Modelling the result as
            // the id would let a branch on the loaded address be pruned at verification time.
            PseudoAddressKind::VariableAddr => {
                return Some(RejectionReason {
                    kind: RejectKind::NotImplemented,
                    detail: "lddw variable_addr pseudo".to_string(),
                });
            }
            // Resolved during CFG construction.
            PseudoAddressKind::CodeAddr
            | PseudoAddressKind::ExternAddr
            | PseudoAddressKind::FuncAddr
            | PseudoAddressKind::MapByIdx
            | PseudoAddressKind::MapValueByIdx => {}
        }
    }
    if (matches!(ins, Instruction::LoadMapFd(_)) || matches!(ins, Instruction::LoadMapAddress(_)))
        && !supports(groups, conformance_groups::BASE64)
    {
        return Some(reject_capability("requires conformance group base64"));
    }
    // A sleepable program can hold a map value across a sleep, so it may only use maps whose
    // elements outlive it. Type 0 says nothing about the map, and is not restricted.
    if info.program_type.is_sleepable
        && let Some(map) = loaded_map(ins, info)
        && map.map_type != 0
        && !platform.get_map_type(map.map_type).usable_in_sleepable
    {
        return Some(reject_capability(&format!(
            "map type {} is not allowed in a sleepable program",
            map.map_type
        )));
    }
    if let Instruction::Mem(Mem {
        access, is_signed, ..
    }) = ins
    {
        if let r @ Some(_) = require_base(groups, access.width.bytes() == 8) {
            return r;
        }
        if *is_signed && !supports(groups, conformance_groups::BASE64) {
            return Some(reject_capability("requires conformance group base64"));
        }
    }
    if matches!(ins, Instruction::Packet(_)) {
        if !supports(groups, conformance_groups::PACKET) {
            return Some(reject_capability("requires conformance group packet"));
        }
        if !info.program_type.legacy_packet_access {
            return Some(reject_capability(
                "legacy packet access is unavailable for this program type",
            ));
        }
    }
    if let Instruction::Atomic(atomic) = ins
        && let r @ Some(_) = require_group_pair(
            groups,
            atomic.access.width.bytes() == 8,
            conformance_groups::ATOMIC64,
            "atomic64",
            conformance_groups::ATOMIC32,
            "atomic32",
        )
    {
        return r;
    }
    None
}

type ResolvedKfuncCalls = BTreeMap<Label, Call>;
type LoweredPseudoLoads = BTreeMap<Label, Instruction>;

/// Lower a single `LoadPseudo` to a concrete instruction.
/// `MapByIdx` / `MapValueByIdx` are rewritten against the current map descriptor table.
/// `CodeAddr`, `FuncAddr` and `ExternAddr` are kept as `LoadPseudo` by `pass_lower_pseudo_loads` so
/// the abstract transformer can type them (`T_FUNC`, and an unknown number); this helper is never
/// called for them. `VariableAddr` is rejected earlier, by `pass_validate_instruction_support`.
fn resolve_pseudo_load(
    pseudo: &LoadPseudo,
    info: &ProgramInfo,
) -> Result<Instruction, InvalidControlFlow> {
    let descriptors = &info.map_descriptors;
    if pseudo.addr.imm < 0 || (pseudo.addr.imm as usize) >= descriptors.len() {
        return Err(InvalidControlFlow {
            message: format!(
                "invalid map index {} (have {} maps)",
                pseudo.addr.imm,
                descriptors.len()
            ),
        });
    }
    let mapfd = descriptors[pseudo.addr.imm as usize].original_fd;
    match pseudo.addr.kind {
        PseudoAddressKind::MapByIdx => Ok(Instruction::LoadMapFd(LoadMapFd {
            dst: pseudo.dst,
            mapfd,
        })),
        PseudoAddressKind::MapValueByIdx => Ok(Instruction::LoadMapAddress(LoadMapAddress {
            dst: pseudo.dst,
            mapfd,
            offset: pseudo.addr.next_imm,
        })),
        _ => unreachable!("pseudo kind handled earlier: {:?}", pseudo.addr.kind),
    }
}

// ---------------------------------------------------------------------------
// add_cfg_nodes — inline function macros
// ---------------------------------------------------------------------------

/// What stays the same while the local calls of a program are inlined.
struct InlineContext<'a> {
    /// The graph as connected before any call was inlined.
    original_cfg: Cfg,
    program_type: &'a EbpfProgramType,
    platform: &'a dyn EbpfPlatform,
    runtime: &'a EbpfRuntimeConfig,
}

/// Update a control-flow graph to inline function macros.
///
/// Walks the transitive closure of CFG nodes starting at `entry_label` and
/// ending at any exit instruction, cloning them into the caller's stack frame.
///
/// The macro's blocks are found in `context.original_cfg`, never in the graph under construction:
/// once a call site inside the macro has itself been inlined, its live successor is that other
/// expansion, and following it would clone another frame's blocks, Exit included, into this frame.
/// `active_call_sites` holds the call sites of the frames being expanded; a macro that reaches one
/// of them calls back into an active frame.
fn add_cfg_nodes(
    builder: &mut CfgBuilder,
    context: &InlineContext,
    caller_label: &Label,
    entry_label: &Label,
    mut active_call_sites: BTreeSet<i32>,
) -> Result<(), InvalidControlFlow> {
    let runtime = context.runtime;
    // Guard at the entry so the check applies uniformly to all invocations
    // (including the top-level one), matching upstream PR #1070.
    let caller_label_str = format!("{caller_label}");
    let stack_frame_depth = caller_label_str
        .chars()
        .filter(|&c| c == STACK_FRAME_DELIMITER)
        .count() as i32
        + 2;
    if stack_frame_depth > runtime.max_call_stack_frames {
        return Err(InvalidControlFlow {
            message: format!(
                "call stack frames exceed {} (max_call_stack_frames)",
                runtime.max_call_stack_frames
            ),
        });
    }
    // The depth bound alone does not bound the size of the inlined program: a chain
    // of callees that each call the next k times clones the innermost one k^depth
    // times. Bound the number of call instances so the CFG stays at most
    // max_inlined_calls times the program size.
    builder.inlined_calls += 1;
    if builder.inlined_calls > runtime.max_inlined_calls {
        return Err(InvalidControlFlow {
            message: format!(
                "inlined local calls exceed {} (max_inlined_calls)",
                runtime.max_inlined_calls
            ),
        });
    }
    active_call_sites.insert(caller_label.from);

    let mut first = true;

    // Get the label of the node to go to on returning from the macro. A
    // well-formed local call has exactly one continuation (its fallthrough);
    // a malformed one (e.g. a local call as the last instruction, or a block
    // with multiple successors) does not. Reject those rather than letting
    // `get_child`'s assertion fire.
    if builder.prog.cfg.out_degree(caller_label) != 1 {
        return Err(InvalidControlFlow {
            message: format!("local call at {caller_label} must have exactly one continuation"),
        });
    }
    let exit_to_label = builder.prog.cfg.get_child(caller_label);

    // Construct the variable prefix to use for the new stack frame
    // and store a copy in the CallLocal instruction since the instruction-specific
    // labels may only exist until the CFG is simplified.
    let stack_frame_prefix = format!("{caller_label}");
    if let Instruction::CallLocal(pcall) = builder.prog.instruction_at_mut(caller_label) {
        pcall.stack_frame_prefix = Rc::from(stack_frame_prefix.as_str());
    }

    // Walk the transitive closure of CFG nodes starting at entry_label and ending at
    // any exit instruction.
    let mut macro_labels = BTreeSet::new();
    macro_labels.insert(entry_label.clone());
    let mut seen_labels = BTreeSet::new();
    seen_labels.insert(entry_label.clone());

    while let Some(macro_label) = macro_labels.pop_first() {
        // Only call sites are active, and a jump label's source is never one.
        if active_call_sites.contains(&macro_label.from) {
            return Err(InvalidControlFlow {
                message: format!("{stack_frame_prefix}: illegal recursion"),
            });
        }

        // Clone the macro block into a new block with the new stack frame prefix.
        let label = Label::new_full(macro_label.from, macro_label.to, stack_frame_prefix.clone());
        let mut inst = builder.prog.instruction_at(&macro_label).clone();
        match &mut inst {
            Instruction::Exit(pexit) => {
                pexit.stack_frame_prefix = Rc::from(label.stack_frame_prefix.as_str());
            }
            Instruction::Call(pcall) => {
                pcall.stack_frame_prefix = Rc::from(label.stack_frame_prefix.as_str());
            }
            _ => {}
        }
        builder.insert(label.clone(), inst);

        if first {
            // Add an edge from the caller to the new block.
            first = false;
            builder.add_child(caller_label, &label);
        }

        // Walk all successor nodes, enqueuing any not-yet-cloned macro block.
        for next_macro_label in context.original_cfg.children_of(&macro_label) {
            if *next_macro_label != Label::exit() && !seen_labels.contains(next_macro_label) {
                macro_labels.insert(next_macro_label.clone());
                seen_labels.insert(next_macro_label.clone());
            }
        }
    }

    // Reconstruct the cloned subprogram's internal edges now that every macro
    // block has been cloned. This must run as a second pass: reconstructing
    // edges while cloning (from already-cloned predecessors) loses any
    // back-edge, because a loop latch is cloned after its head, so the
    // latch->head edge is never re-added. The clone would then be analyzed
    // straight-line, without widening or loop-counter insertion, missing a
    // pointer that walks out of bounds across iterations.
    for macro_label in &seen_labels {
        let label = Label::new_full(macro_label.from, macro_label.to, stack_frame_prefix.clone());
        for next_macro_label in context.original_cfg.children_of(macro_label) {
            if *next_macro_label == Label::exit() {
                // This is an exit transition, so add an edge to the block to
                // execute upon returning from the macro.
                builder.add_child(&label, &exit_to_label);
            } else {
                let next_label = Label::new_full(
                    next_macro_label.from,
                    next_macro_label.to,
                    stack_frame_prefix.clone(),
                );
                builder.add_child(&label, &next_label);
            }
        }
        if is_tail_call_site(
            builder.prog.instruction_at(&label),
            context.program_type,
            context.platform,
        ) {
            // A successful tail call replaces only the current frame: the target program's exit
            // returns to the caller of this subprogram, with the target's r0 and without running
            // the rest of the subprogram. Give the site a second successor that pops the frame
            // like an Exit would and sets r0 to the target's return value. The call itself, as a
            // packet-reallocating helper, forgets packet pointers that the target may have
            // invalidated.
            let tail_exit_label =
                Label::new_full(label.from, exit_to_label.from, stack_frame_prefix.clone());
            builder.insert(
                tail_exit_label.clone(),
                Instruction::Exit(Exit {
                    stack_frame_prefix: Rc::from(stack_frame_prefix.as_str()),
                    after_tail_call: true,
                }),
            );
            builder.add_child(&label, &tail_exit_label);
            builder.add_child(&tail_exit_label, &exit_to_label);
        }
    }

    // Remove the original edge from the caller node to its successor,
    // since processing now goes through the function macro instead.
    builder.remove_child(caller_label, &exit_to_label);

    // Finally, recurse to replace any nested function macros. The depth
    // guard at the entry of this function covers all call sites.
    let seen_labels_snapshot: Vec<Label> = seen_labels.into_iter().collect();
    for macro_label in &seen_labels_snapshot {
        let label = Label::new_full(macro_label.from, macro_label.to, caller_label_str.clone());
        if builder.prog.cfg.contains(&label)
            && let Instruction::CallLocal(cl) = builder.prog.instruction_at(&label)
        {
            let target = cl.target.clone();
            add_cfg_nodes(builder, context, &label, &target, active_call_sites.clone())?;
        }
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cfg::label::Label;
    use crate::ir::syntax::{
        Bin, BinOp, Call, CallBtf, CallKind, Exit, Instruction, InstructionSeq, Jmp, LoadMapFd,
        LoadPseudo, PseudoAddress, PseudoAddressKind, Reg, Value,
    };
    use crate::linux::linux_platform::LinuxPlatform;
    use crate::spec::config::EbpfVerifierOptions;
    use crate::spec::type_descriptors::{EbpfMapAccess, EbpfMapDescriptor, ProgramInfo};
    use std::rc::Rc;
    use std::sync::Arc;

    fn create_simple_seq() -> InstructionSeq {
        // 0: MOV r1, 10
        // 1: EXIT
        vec![
            (
                Label::new(0),
                Instruction::Bin(Bin {
                    op: BinOp::MOV,
                    dst: Reg { v: 1 },
                    v: Value::Imm(crate::ir::syntax::Imm { v: 10 }),
                    is64: true,
                    lddw: false,
                }),
                None,
            ),
            (
                Label::new(1),
                Instruction::Exit(crate::ir::syntax::Exit {
                    stack_frame_prefix: Rc::from(""),
                    after_tail_call: false,
                }),
                None,
            ),
        ]
    }

    /// An xdp program: whether a helper such as bpf_tail_call may be called depends on the type of
    /// the program.
    fn xdp_info() -> ProgramInfo {
        ProgramInfo {
            program_type: LinuxPlatform::new().get_program_type("xdp", ""),
            ..ProgramInfo::default()
        }
    }

    #[test]
    fn test_program_from_sequence_simple() {
        let seq = create_simple_seq();
        let info = ProgramInfo::default();
        let platform = LinuxPlatform::new();
        let opts = EbpfVerifierOptions::default();

        let prog =
            Program::from_sequence(&seq, &info, &platform, &opts).expect("Result should be Ok");

        // Check CFG structure
        // Entry -> 0 -> 1 -> Exit
        let entry = Label::entry();
        let exit = Label::exit();
        let l0 = Label::new(0);
        let l1 = Label::new(1);

        assert!(prog.cfg.contains(&entry));
        assert!(prog.cfg.contains(&exit));
        assert!(prog.cfg.contains(&l0));
        assert!(prog.cfg.contains(&l1));

        // Edges
        // Entry -> 0
        let children_entry = prog.cfg.children_of(&entry);
        assert!(children_entry.contains(&l0));

        // 0 -> 1 (fallthrough)
        let children_0 = prog.cfg.children_of(&l0);
        assert!(children_0.contains(&l1));

        // 1 -> Exit
        let children_1 = prog.cfg.children_of(&l1);
        assert!(children_1.contains(&exit));
    }

    /// A jump whose target is not an instruction boundary (e.g. the second slot
    /// of a wide `lddw`, or any non-instruction offset) must be rejected as
    /// invalid control flow rather than panicking in CFG construction.
    #[test]
    fn jump_to_non_instruction_target_is_rejected() {
        let seq: InstructionSeq = vec![
            (
                Label::new(0),
                Instruction::Jmp(Jmp {
                    cond: None,
                    target: Label::new(7), // no instruction at label 7
                }),
                None,
            ),
            (
                Label::new(1),
                Instruction::Exit(crate::ir::syntax::Exit {
                    stack_frame_prefix: Rc::from(""),
                    after_tail_call: false,
                }),
                None,
            ),
        ];
        let info = ProgramInfo::default();
        let platform = LinuxPlatform::new();
        let opts = EbpfVerifierOptions::default();
        let err = Program::from_sequence(&seq, &info, &platform, &opts)
            .err()
            .expect("expected InvalidControlFlow rejection");
        assert!(err.message.contains("instruction boundary"));
    }

    #[test]
    fn test_program_empty_error() {
        let seq: InstructionSeq = Vec::new();
        let info = ProgramInfo::default();
        let platform = LinuxPlatform::new();
        let opts = EbpfVerifierOptions::default();

        let res = Program::from_sequence(&seq, &info, &platform, &opts);
        assert!(res.is_err());
    }

    #[test]
    fn test_lddw_variable_addr_is_rejected() {
        let seq = vec![
            (
                Label::new(0),
                Instruction::LoadPseudo(LoadPseudo {
                    dst: Reg { v: 1 },
                    addr: PseudoAddress {
                        kind: PseudoAddressKind::VariableAddr,
                        imm: 0x5566_7788_u32 as i32,
                        next_imm: 0x1122_3344_u32 as i32,
                    },
                }),
                None,
            ),
            (
                Label::new(1),
                Instruction::Exit(Exit {
                    stack_frame_prefix: Rc::from(""),
                    after_tail_call: false,
                }),
                None,
            ),
        ];

        let info = ProgramInfo::default();
        let platform = LinuxPlatform::new();
        let opts = EbpfVerifierOptions::default();
        let Err(err) = Program::from_sequence(&seq, &info, &platform, &opts) else {
            panic!("the address of a platform variable is not modeled")
        };
        assert_eq!(
            err.message,
            "not implemented: lddw variable_addr pseudo (at 0)"
        );
    }

    #[test]
    fn test_lddw_code_addr_is_preserved() {
        let seq = vec![
            (
                Label::new(0),
                Instruction::LoadPseudo(LoadPseudo {
                    dst: Reg { v: 2 },
                    addr: PseudoAddress {
                        kind: PseudoAddressKind::CodeAddr,
                        imm: 11,
                        next_imm: 0,
                    },
                }),
                None,
            ),
            (
                Label::new(1),
                Instruction::Exit(Exit {
                    stack_frame_prefix: Rc::from(""),
                    after_tail_call: false,
                }),
                None,
            ),
        ];

        let info = ProgramInfo::default();
        let platform = LinuxPlatform::new();
        let opts = EbpfVerifierOptions::default();
        let program =
            Program::from_sequence(&seq, &info, &platform, &opts).expect("expected valid CFG");

        match program.instruction_at(&Label::new(0)) {
            Instruction::LoadPseudo(pseudo) => {
                assert_eq!(pseudo.dst, Reg { v: 2 });
                assert_eq!(pseudo.addr.kind, PseudoAddressKind::CodeAddr);
                assert_eq!(pseudo.addr.imm, 11);
            }
            other => panic!("expected code_addr LoadPseudo to be preserved, got {other:?}"),
        }
    }

    #[test]
    fn test_callback_target_sets_track_reachable_exit() {
        let seq = vec![
            (
                Label::new(0),
                Instruction::Bin(Bin {
                    op: BinOp::MOV,
                    dst: Reg { v: 0 },
                    v: Value::Imm(crate::ir::syntax::Imm { v: 0 }),
                    is64: true,
                    lddw: false,
                }),
                None,
            ),
            (
                Label::new(1),
                Instruction::Exit(Exit {
                    stack_frame_prefix: Rc::from(""),
                    after_tail_call: false,
                }),
                None,
            ),
            (
                Label::new(2),
                Instruction::Jmp(Jmp {
                    cond: None,
                    target: Label::new(2),
                }),
                None,
            ),
        ];

        let info = ProgramInfo::default();
        let platform = LinuxPlatform::new();
        let opts = EbpfVerifierOptions::default();
        let prog =
            Program::from_sequence(&seq, &info, &platform, &opts).expect("expected valid CFG");

        assert!(prog.callback_target_labels().contains(&0));
        assert!(prog.callback_target_labels().contains(&2));

        assert!(prog.callback_targets_with_exit().contains(&0));
        assert!(!prog.callback_targets_with_exit().contains(&2));
    }

    #[test]
    fn test_tail_call_chain_depth_above_33_is_rejected() {
        let mut seq: InstructionSeq = Vec::new();
        for i in 0..34 {
            seq.push((
                Label::new(i),
                Instruction::Call(Call {
                    func: 12,
                    kind: CallKind::Helper,
                    module: 0,
                    name: Rc::from("tail_call"),
                    is_supported: true,
                    unsupported_reason: Rc::from(""),
                    contract: crate::ir::syntax::CallContract::default(),
                    stack_frame_prefix: Rc::from(""),
                }),
                None,
            ));
        }
        seq.push((
            Label::new(34),
            Instruction::Exit(Exit {
                stack_frame_prefix: Rc::from(""),
                after_tail_call: false,
            }),
            None,
        ));

        let info = xdp_info();
        let platform = LinuxPlatform::new();
        let opts = EbpfVerifierOptions::default();
        let Err(err) = Program::from_sequence(&seq, &info, &platform, &opts) else {
            panic!("must reject >33 tail calls")
        };
        assert!(err.message.contains("tail call chain depth exceeds 33"));
    }

    #[test]
    fn test_tail_call_chain_depth_of_33_is_accepted() {
        let mut seq: InstructionSeq = Vec::new();
        for i in 0..33 {
            seq.push((
                Label::new(i),
                Instruction::Call(Call {
                    func: 12,
                    kind: CallKind::Helper,
                    module: 0,
                    name: Rc::from("tail_call"),
                    is_supported: true,
                    unsupported_reason: Rc::from(""),
                    contract: crate::ir::syntax::CallContract::default(),
                    stack_frame_prefix: Rc::from(""),
                }),
                None,
            ));
        }
        seq.push((
            Label::new(33),
            Instruction::Exit(Exit {
                stack_frame_prefix: Rc::from(""),
                after_tail_call: false,
            }),
            None,
        ));

        let info = xdp_info();
        let platform = LinuxPlatform::new();
        let opts = EbpfVerifierOptions::default();
        Program::from_sequence(&seq, &info, &platform, &opts).expect("depth 33 should be accepted");
    }

    #[test]
    fn test_lddw_map_by_index_still_resolves() {
        let seq = vec![
            (
                Label::new(0),
                Instruction::LoadPseudo(LoadPseudo {
                    dst: Reg { v: 1 },
                    addr: PseudoAddress {
                        kind: PseudoAddressKind::MapByIdx,
                        imm: 0,
                        next_imm: 0,
                    },
                }),
                None,
            ),
            (
                Label::new(1),
                Instruction::Exit(Exit {
                    stack_frame_prefix: Rc::from(""),
                    after_tail_call: false,
                }),
                None,
            ),
        ];

        let mut info = ProgramInfo::default();
        Arc::make_mut(&mut info.map_descriptors).push(EbpfMapDescriptor {
            original_fd: 123,
            map_type: 1,
            key_size: 4,
            value_size: 8,
            max_entries: 16,
            inner_map_fd: 0,
            name: String::new(),
            is_inner_map_template: false,
            program_access: EbpfMapAccess::ReadWrite,
        });
        let platform = LinuxPlatform::new();
        let opts = EbpfVerifierOptions::default();
        let program = Program::from_sequence(&seq, &info, &platform, &opts)
            .expect("map-by-index must resolve");
        assert_eq!(
            program.instruction_at(&Label::new(0)),
            &Instruction::LoadMapFd(LoadMapFd {
                dst: Reg { v: 1 },
                mapfd: 123
            })
        );
    }

    #[test]
    fn test_call_btf_unknown_kfunc_is_rejected() {
        let seq = vec![
            (
                Label::new(0),
                Instruction::CallBtf(CallBtf {
                    btf_id: 1,
                    module: 0,
                }),
                None,
            ),
            (
                Label::new(1),
                Instruction::Exit(Exit {
                    stack_frame_prefix: Rc::from(""),
                    after_tail_call: false,
                }),
                None,
            ),
        ];

        let info = ProgramInfo::default();
        let platform = LinuxPlatform::new();
        let opts = EbpfVerifierOptions::default();
        let Err(err) = Program::from_sequence(&seq, &info, &platform, &opts) else {
            panic!("unknown kfunc id must be rejected")
        };
        assert!(
            err.message
                .contains("not implemented: kfunc prototype lookup failed for BTF id 1")
        );
        assert!(err.message.contains("(at 0)"));
    }

    #[test]
    fn test_call_btf_known_kfunc_is_lowered_to_call() {
        let seq = vec![
            (
                Label::new(0),
                Instruction::CallBtf(CallBtf {
                    btf_id: 1000,
                    module: 0,
                }),
                None,
            ),
            (
                Label::new(1),
                Instruction::Exit(Exit {
                    stack_frame_prefix: Rc::from(""),
                    after_tail_call: false,
                }),
                None,
            ),
        ];

        let info = ProgramInfo::default();
        let platform = LinuxPlatform::new();
        let opts = EbpfVerifierOptions::default();
        let program =
            Program::from_sequence(&seq, &info, &platform, &opts).expect("known kfunc must pass");
        match program.instruction_at(&Label::new(0)) {
            Instruction::Call(call) => {
                assert_eq!(call.kind, CallKind::Kfunc);
                assert_eq!(call.func, 1000);
            }
            other => panic!("expected lowered kfunc call, got {other:?}"),
        }
    }

    #[test]
    fn test_kfunc_btf_id_overlap_with_tail_call_helper_is_not_misclassified() {
        let mut seq: InstructionSeq = Vec::new();
        for i in 0..34 {
            seq.push((
                Label::new(i),
                Instruction::CallBtf(CallBtf {
                    btf_id: 12,
                    module: 0,
                }),
                None,
            ));
        }
        seq.push((
            Label::new(34),
            Instruction::Exit(Exit {
                stack_frame_prefix: Rc::from(""),
                after_tail_call: false,
            }),
            None,
        ));

        let info = ProgramInfo::default();
        let platform = LinuxPlatform::new();
        let opts = EbpfVerifierOptions::default();
        Program::from_sequence(&seq, &info, &platform, &opts)
            .expect("kfunc id overlap must not trigger tail-call-depth rejection");
    }
}
