// Copyright (c) Prevail Verifier contributors.
// SPDX-License-Identifier: MIT

mod common;

use prevail::cfg::label::Label;
use prevail::result::InvariantPoint;
use prevail::spec::config::EbpfVerifierOptions;

#[test]
fn parity_drift_bpf_lb_dlb_l4_from_netdev_edge_380_381() {
    let analysis = common::analyze_sample(
        "bpf_cilium_test/bpf_lb-DLB_L4.o",
        "from-netdev",
        EbpfVerifierOptions::default(),
    );
    assert!(analysis.passed());
    let target = Label::new_with_to(380, 381);
    let rendered = analysis
        .invariant_at(&target, InvariantPoint::Post)
        .expect("the edge exists")
        .to_string();

    // Upstream C++ at this exact edge has:
    // s[4008...4015].svalue-s[4024...4031].svalue<=254
    // Rust currently keeps <=255.
    assert!(
        rendered.contains("s[4008...4015].svalue-s[4024...4031].svalue<=254"),
        "missing upstream relation at {target}; invariant was: {rendered}"
    );
}
