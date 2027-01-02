// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// xtask/src/commands/kani.rs

//! Kani command: bounded model checking of the proof harnesses
//! (`#[cfg(kani)] mod proofs`) of every crate that holds one, with the pinned
//! Kani release (docs/testing.md § Bounded verification).
//!
//! The command finds every crate holding a harness ([`harnessed`]), checks
//! `cargo kani --version` against [`KANI_VERSION`], then runs
//! `cargo kani --tests -p <package>` for each selected crate, which builds it in
//! the host test configuration. It streams Kani's output and judges each
//! harness's checks itself as well as Kani's verdict ([`Judge`]), so that an
//! undetermined check fails the run whatever verdict Kani gives. Every
//! process of the run is held to [`MEMORY_LIMIT_GIB`] of address space, so a
//! harness too large fails by name instead of exhausting the host's memory,
//! each harness to [`HARNESS_TIME_LIMIT_SECS`], and the run closes with every
//! harness's verdict and time. CI's `kani` jobs run it
//! (`.github/workflows/kani.yml`), and so does the development host.
//! With `--since`, the run verifies
//! only the crates the change from a base commit can affect ([`affected`]).
//! With `--shard k/n`, it verifies one part of one crate's harnesses
//! ([`Shard`]), and `--plan` prints the parts CI's matrix runs, one job each:
//! a whole crate, or each shard of a crate [`SHARDS`] splits.

use std::fmt::Write as _;
use std::io::{BufRead, BufReader};
use std::path::Path;
use std::process::{Command, Stdio};

use crate::affected::{self, Input, Workspace};
use crate::cli::KaniArgs;
use crate::context::Context as BuildContext;
use crate::error::{Context, Result, bail, err};
use crate::run_record::{self, Kind, Source, Start};
use crate::util::step;

/// The inputs of every crate's verification beside those of every build
/// ([`affected::WORKSPACE_WIDE`], the toolchain pin among them): what can
/// change a harness's verdict or what is stored as one. That is this
/// command, which holds the Kani pin, the arguments and the memory limit it
/// runs `cargo kani` with, and the judge of Kani's output, and the workflow
/// whose `prove` job runs it and stores its pass, whose steps and
/// environment a pass's key would otherwise not name. What decides only
/// which crates are verified, or whether a job runs them (the selection in
/// `xtask/src/affected.rs`, the calling workflows), is not one.
const KANI_INPUTS: &[&str] = &["xtask/src/commands/kani.rs", ".github/workflows/kani.yml"];

/// The workflow that calls the `kani` jobs, saying whether to skip stored
/// passes. A change to it moves no harness's
/// verdict, but can break how it calls the jobs, which only a run that
/// verifies a crate exercises. So a `--since` selection that it changes also
/// takes the crate with the fewest harnesses, whose jobs the plan keeps
/// whatever passes are stored. Its own runs pass no `--since`: there the
/// call is exercised by the next run that owes a job, or by a dispatch with
/// `kani-prove-all`. A change to `kani.yml`, which holds the jobs' steps, is an input
/// of every verification ([`KANI_INPUTS`]).
const KANI_JOB: &[&str] = &[".github/workflows/kani-fuzz.yml"];

/// The Kani release every run uses (docs/build-system.md § Toolchain). A
/// toolchain bump moves it to the newest release that builds the harnessed
/// crates.
pub const KANI_VERSION: &str = "0.68.0";

/// The address space, in GiB, each process of a run may map: `cargo`, the
/// Kani compiler, and each harness's CBMC, which Kani runs one at a time.
/// Derived from the runner CI's `kani` jobs run on (`ubuntu-latest` for a
/// public repository: 4 vCPUs, 16 GB): a harness gets 12 GiB, and the other
/// 4 GB stay with the runner's own processes, so a harness that needs more
/// fails with an out-of-memory error, which [`Judge`] reports by name, where
/// without the limit the runner is shut down and the job reports nothing.
pub(crate) const MEMORY_LIMIT_GIB: u64 = 12;

/// The wall-clock time, in seconds, each harness's CBMC may run: Kani's
/// `--harness-timeout`, which stops a harness's CBMC at the limit and goes on
/// with the next harness, so a slow harness fails by name, as over budget
/// ([`Verdict::OverBudget`]), and costs the run no more than the limit. A
/// backstop set from the measured full run (docs/testing.md
/// § Bounded verification), not a bound a harness is sized to: one over it
/// is a defect of the harness.
const HARNESS_TIME_LIMIT_SECS: u32 = 600;

/// How many harnesses the closing list of the slowest names.
const SLOWEST: usize = 10;

/// The crates CI verifies in more than one job, each with its number of
/// shards; every other crate is one job. A crate whose harnesses' times sum
/// to more than about 10 minutes on CI's runner is split into the fewest
/// shards that keep each shard's sum under 450 s by the times its
/// [`WEIGHTS`] were taken from, so that no job's proofs pass the 10 minutes
/// with the runner's spread between runs (docs/testing.md § Bounded
/// verification, Shards); the closing report's time per crate gives the sums, a
/// shard run's labelled with its shard. `--plan` fails on an entry that
/// names no crate holding a harness. A split crate's harnesses are dealt to
/// its shards by their [`WEIGHTS`].
const SHARDS: &[(&str, usize)] = &[
    ("app-manifest", 4),
    ("boot-firmware", 4),
    ("devmgr-firmware", 5),
    ("elf", 3),
    ("fatfs-parse", 3),
    ("ipc", 26),
    ("objsig", 6),
    ("sessiond-config", 12),
];

/// The verification time, in whole seconds on CI's runner, of each harness
/// of a split crate that takes [`WEIGHT_THRESHOLD_SECS`] or more, by its
/// package and its path in the crate: the weights [`Shard::of`] deals a
/// crate's harnesses to its shards by, every harness this table does not name
/// weighing [`DEFAULT_WEIGHT_SECS`]. Taken from the closing reports of the
/// newest runs that verified each shard of the crate; a run flags a harness
/// whose time has moved from its weight, or that has reached the threshold
/// with no entry ([`weight_flags`]). A host test fails on an entry that names
/// no harness of the tree. The times of app-manifest, devmgr-firmware and
/// fatfs-parse are those of `kani-fuzz.yml` run 50935159438; those of ipc are
/// those of its runs 52101495159, 52127907292 and 52134516095, each harness's
/// the newest, since no one run proved its every shard; those of
/// sessiond-config are those of its run 52123681298; those of boot-firmware,
/// elf and objsig are those of `build-test` run 49823436782, but for objsig's
/// two layout proofs of version 1, whose times are those of `build-test` run
/// 50425469333.
const WEIGHTS: &[(&str, &str, u32)] = &[
    (
        "app-manifest",
        "property::proofs::a_list_field_step_is_read_exactly",
        118,
    ),
    (
        "app-manifest",
        "property::proofs::a_single_field_step_is_read_exactly",
        121,
    ),
    (
        "app-manifest",
        "property::proofs::any_key_is_read_exactly",
        164,
    ),
    (
        "app-manifest",
        "property::proofs::every_grant_ask_is_read_exactly",
        76,
    ),
    (
        "app-manifest",
        "property::proofs::every_short_ask_is_read_exactly",
        113,
    ),
    (
        "app-manifest",
        "property::proofs::every_short_name_or_path_is_read_exactly",
        121,
    ),
    (
        "app-manifest",
        "property::proofs::every_short_word_is_read_exactly",
        107,
    ),
    (
        "app-manifest",
        "property::proofs::the_command_and_runtime_asks_are_read_exactly",
        63,
    ),
    (
        "app-manifest",
        "property::proofs::the_designated_and_namespace_asks_are_read_exactly",
        163,
    ),
    (
        "app-manifest",
        "property::proofs::the_first_token_is_read_exactly",
        106,
    ),
    (
        "app-manifest",
        "property::proofs::the_read_only_namespace_ask_is_read_exactly",
        101,
    ),
    (
        "boot-firmware",
        "dtb::proofs::every_compatible_walk_step_nests_its_nodes",
        204,
    ),
    (
        "boot-firmware",
        "dtb::proofs::every_compatible_walk_step_records_its_compatible",
        79,
    ),
    (
        "boot-firmware",
        "dtb::proofs::every_compatible_walk_step_records_its_reg",
        95,
    ),
    (
        "boot-firmware",
        "dtb::proofs::every_cpu_walk_step_records_its_compatible",
        63,
    ),
    (
        "boot-firmware",
        "dtb::proofs::every_imsic_node_places_its_files_a_page_apart",
        90,
    ),
    (
        "boot-firmware",
        "dtb::proofs::every_imsic_node_places_its_files_at_an_overflowing_stride",
        125,
    ),
    (
        "boot-firmware",
        "dtb::proofs::every_imsic_node_places_its_files_two_pages_apart",
        77,
    ),
    (
        "boot-firmware",
        "dtb::proofs::every_intc_walk_step_records_its_compatible",
        79,
    ),
    (
        "boot-firmware",
        "dtb::proofs::every_memory_walk_step_nests_its_nodes",
        118,
    ),
    (
        "boot-firmware",
        "dtb::proofs::every_memory_walk_step_records_its_reg",
        109,
    ),
    (
        "boot-firmware",
        "numa::proofs::every_domain_add_keeps_the_set_ascending",
        162,
    ),
    (
        "devmgr-firmware",
        "aml::proofs::every_descriptor_step_goes_on_or_stops",
        108,
    ),
    (
        "devmgr-firmware",
        "aml::proofs::every_extended_named_object_reads_as_its_skip",
        80,
    ),
    (
        "devmgr-firmware",
        "aml::proofs::every_external_and_alias_reads_as_its_skip",
        96,
    ),
    (
        "devmgr-firmware",
        "aml::proofs::every_irq_descriptor_reports_as_its_resources",
        157,
    ),
    (
        "devmgr-firmware",
        "aml::proofs::every_irq_descriptor_with_flags_reports_as_its_resources",
        267,
    ),
    (
        "devmgr-firmware",
        "dtb::proofs::every_walk_step_takes_its_cells",
        193,
    ),
    (
        "devmgr-firmware",
        "root_routes::proofs::every_prt_entry_reads_as_its_fields",
        186,
    ),
    ("elf", "proofs::every_load_segment_fits_or_is_refused", 87),
    (
        "elf",
        "proofs::every_load_segment_has_its_headers_fields",
        108,
    ),
    ("elf", "proofs::every_load_segment_is_its_header", 106),
    (
        "elf",
        "proofs::the_note_is_located_as_the_walk_finds_it",
        99,
    ),
    (
        "elf",
        "proofs::the_relocation_table_is_located_as_its_tags_say",
        81,
    ),
    (
        "elf",
        "proofs::the_streamed_note_is_located_as_the_walk_finds_it",
        123,
    ),
    (
        "fatfs-parse",
        "proofs::each_long_name_slot_steps_a_removal_scan_name",
        82,
    ),
    (
        "fatfs-parse",
        "proofs::each_long_name_slot_steps_its_run",
        94,
    ),
    (
        "fatfs-parse",
        "proofs::each_other_slot_steps_a_removal_scan_match",
        261,
    ),
    (
        "fatfs-parse",
        "proofs::each_other_slot_steps_a_removal_scan_places",
        142,
    ),
    (
        "fatfs-parse",
        "proofs::every_composed_numeric_tail_reads_back",
        97,
    ),
    (
        "fatfs-parse",
        "proofs::every_directory_slot_holds_the_entry_contract",
        168,
    ),
    (
        "fatfs-parse",
        "proofs::every_short_long_name_is_matched",
        71,
    ),
    ("fatfs-parse", "proofs::every_short_name_is_encoded", 63),
    ("ipc", "bootstrap::proofs::every_round_is_read_exactly", 79),
    (
        "ipc",
        "devmgr_labels::proofs::every_block_request_is_read_exactly",
        154,
    ),
    (
        "ipc",
        "log_labels::proofs::every_log_minter_request_is_read_as_its_minters",
        94,
    ),
    (
        "ipc",
        "log_query::proofs::every_origin_is_read_back_as_it_was_built",
        261,
    ),
    (
        "ipc",
        "log_query::proofs::every_origin_reply_is_decoded_exactly",
        121,
    ),
    (
        "ipc",
        "log_query::proofs::every_slot_entry_is_read_exactly",
        218,
    ),
    (
        "ipc",
        "log_query::proofs::every_slot_entry_round_trips",
        248,
    ),
    (
        "ipc",
        "log_query::proofs::every_slot_identity_is_read_back_as_it_was_built",
        165,
    ),
    (
        "ipc",
        "log_record::proofs::every_short_record_is_decoded_whole",
        267,
    ),
    (
        "ipc",
        "memmgr_capture::proofs::every_destination_is_split_exactly",
        152,
    ),
    (
        "ipc",
        "procmgr_labels::proofs::every_app_entry_is_read_back_as_it_was_built",
        73,
    ),
    (
        "ipc",
        "procmgr_labels::proofs::every_child_entry_is_read_exactly",
        152,
    ),
    (
        "ipc",
        "procmgr_labels::proofs::every_child_entry_round_trips",
        119,
    ),
    (
        "ipc",
        "procmgr_labels::proofs::every_identity_answer_is_decoded_exactly",
        83,
    ),
    (
        "ipc",
        "procmgr_labels::proofs::every_identity_answer_is_read_back_as_it_was_built",
        214,
    ),
    (
        "ipc",
        "procmgr_labels::proofs::every_install_round_is_decoded_exactly",
        86,
    ),
    (
        "ipc",
        "procmgr_labels::proofs::every_open_index_request_of_one_pin_is_decoded_exactly",
        245,
    ),
    (
        "ipc",
        "procmgr_labels::proofs::every_open_index_request_shorter_than_one_pin_is_decoded_exactly",
        307,
    ),
    (
        "ipc",
        "procmgr_labels::proofs::every_process_entry_is_read_exactly",
        137,
    ),
    (
        "ipc",
        "procmgr_labels::proofs::every_process_entry_round_trips",
        140,
    ),
    (
        "ipc",
        "procmgr_labels::proofs::every_read_app_file_request_is_decoded_in_place",
        117,
    ),
    (
        "ipc",
        "procmgr_labels::proofs::every_read_member_request_is_decoded_in_place",
        202,
    ),
    (
        "ipc",
        "procmgr_labels::proofs::every_read_verified_reply_is_decoded_exactly",
        111,
    ),
    (
        "ipc",
        "procmgr_labels::proofs::every_request_is_decided_by_the_first_failing_check",
        108,
    ),
    (
        "ipc",
        "procmgr_labels::proofs::every_take_events_reply_is_read_exactly",
        122,
    ),
    (
        "ipc",
        "procmgr_snapshot::proofs::every_checkpoint_is_decoded_exactly",
        167,
    ),
    (
        "ipc",
        "procmgr_snapshot::proofs::every_region_entry_is_decoded_exactly",
        104,
    ),
    (
        "ipc",
        "procmgr_snapshot::proofs::every_run_entry_is_decoded_exactly",
        76,
    ),
    (
        "ipc",
        "procmgr_snapshot::proofs::every_thread_record_round_trips",
        69,
    ),
    (
        "ipc",
        "reply::proofs::every_reply_of_capabilities_is_taken_whole_or_not_at_all",
        102,
    ),
    (
        "ipc",
        "sessiond_labels::proofs::every_open_is_read_exactly",
        333,
    ),
    (
        "ipc",
        "stop_labels::proofs::every_candidate_is_read_exactly",
        201,
    ),
    (
        "ipc",
        "stop_labels::proofs::every_candidate_round_trips",
        133,
    ),
    (
        "ipc",
        "svcmgr_labels::proofs::every_exact_name_is_read_exactly",
        145,
    ),
    (
        "ipc",
        "svcmgr_labels::proofs::every_name_block_is_read_at_its_length",
        112,
    ),
    ("ipc", "svcmgr_labels::proofs::every_name_round_trips", 150),
    (
        "ipc",
        "svcmgr_labels::proofs::every_named_request_is_read_at_its_length",
        120,
    ),
    (
        "ipc",
        "svcmgr_labels::proofs::every_stop_source_is_read_exactly",
        173,
    ),
    (
        "ipc",
        "svcmgr_labels::proofs::every_stop_source_round_trips",
        293,
    ),
    (
        "ipc",
        "vfsd_labels::proofs::every_minter_request_is_read_as_its_minters",
        65,
    ),
    (
        "ipc",
        "viewd_labels::proofs::every_grants_init_is_read_in_place",
        229,
    ),
    (
        "ipc",
        "viewd_labels::proofs::every_job_request_is_read_in_place",
        93,
    ),
    (
        "ipc",
        "viewd_labels::proofs::every_launch_request_is_read_in_place",
        164,
    ),
    (
        "ipc",
        "viewd_labels::proofs::every_named_caps_request_is_read_in_place",
        217,
    ),
    (
        "ipc",
        "viewd_labels::proofs::every_referral_reply_is_read_exactly",
        168,
    ),
    (
        "ipc",
        "viewd_labels::proofs::every_reply_is_read_exactly",
        102,
    ),
    (
        "ipc",
        "viewd_labels::proofs::every_request_is_decided_and_read_in_place",
        150,
    ),
    (
        "ipc",
        "viewd_labels::proofs::every_resolve_answer_is_read_in_place",
        68,
    ),
    (
        "ipc",
        "viewd_labels::proofs::every_resolve_is_read_back_as_it_was_built",
        169,
    ),
    (
        "objsig",
        "enrol::proofs::every_key_id_is_found_revoked_exactly_when_listed",
        272,
    ),
    (
        "objsig",
        "enrol::proofs::every_request_of_version_2_lays_out_as_its_header_says",
        161,
    ),
    (
        "objsig",
        "enrol::proofs::every_store_of_version_2_lays_out_as_its_header_says",
        89,
    ),
    (
        "objsig",
        "name::proofs::a_relative_path_of_2_bytes_is_slash_separated_components",
        77,
    ),
    (
        "objsig",
        "name::proofs::a_relative_path_of_3_bytes_is_slash_separated_components",
        115,
    ),
    (
        "objsig",
        "name::proofs::a_relative_path_of_4_bytes_is_slash_separated_components",
        191,
    ),
    (
        "objsig",
        "prefix::proofs::every_prefix_is_judged_by_its_form",
        77,
    ),
    (
        "objsig",
        "store::proofs::every_anchors_fields_are_checked_as_read",
        83,
    ),
    (
        "objsig",
        "trailer::proofs::a_block_of_certificates_cuts_into_its_record_fields",
        99,
    ),
    (
        "objsig",
        "trailer::proofs::a_certificate_of_another_length_is_refused",
        115,
    ),
    (
        "objsig",
        "trailer::proofs::a_record_with_a_version_2_length_certificate_decodes_its_fields",
        130,
    ),
    (
        "objsig",
        "trailer::proofs::a_record_with_a_version_3_length_certificate_decodes_its_fields",
        132,
    ),
    (
        "objsig",
        "trailer::proofs::a_record_with_two_certificates_decodes_its_fields",
        125,
    ),
    (
        "objsig",
        "trailer::proofs::a_record_without_a_certificate_decodes_its_fields",
        114,
    ),
    (
        "objsig",
        "trailer::proofs::every_block_cuts_into_its_record_fields",
        111,
    ),
    (
        "sessiond-config",
        "endpoints::proofs::endpoint_step_holds_from_any_state",
        154,
    ),
    (
        "sessiond-config",
        "endpoints::proofs::endpoints_list_holds_on_every_value_of_up_to_1_byte",
        81,
    ),
    (
        "sessiond-config",
        "endpoints::proofs::use_step_holds_from_any_state",
        128,
    ),
    (
        "sessiond-config",
        "endpoints::proofs::used_holds_on_an_entry_with_a_right_of_1_byte",
        83,
    ),
    (
        "sessiond-config",
        "endpoints::proofs::used_holds_on_every_word_of_up_to_4_bytes",
        156,
    ),
    (
        "sessiond-config",
        "endpoints::proofs::uses_list_holds_on_every_value_of_up_to_1_byte",
        92,
    ),
    (
        "sessiond-config",
        "grants::proofs::ceiling_line_holds_on_every_line_form",
        67,
    ),
    (
        "sessiond-config",
        "grants::proofs::ceiling_step_holds_from_any_state",
        108,
    ),
    (
        "sessiond-config",
        "grants::proofs::grant_line_holds_on_every_line_form",
        166,
    ),
    (
        "sessiond-config",
        "grants::proofs::grants_step_holds_from_any_state",
        69,
    ),
    (
        "sessiond-config",
        "policy::proofs::policy_line_holds_on_one_pin",
        105,
    ),
    (
        "sessiond-config",
        "policy::proofs::policy_line_holds_on_the_ceiling_lists",
        91,
    ),
    (
        "sessiond-config",
        "policy::proofs::policy_line_holds_on_the_clamp_and_admission",
        61,
    ),
    (
        "sessiond-config",
        "policy::proofs::policy_line_holds_on_the_local_root_and_one_pin",
        298,
    ),
    (
        "sessiond-config",
        "policy::proofs::policy_line_holds_on_two_ascending_pins",
        234,
    ),
    (
        "sessiond-config",
        "policy::proofs::policy_line_holds_on_two_descending_pins",
        178,
    ),
    (
        "sessiond-config",
        "policy::proofs::policy_line_holds_on_two_equal_pins",
        172,
    ),
    (
        "sessiond-config",
        "policy::proofs::policy_step_holds_on_clients_and_recovery",
        84,
    ),
    (
        "sessiond-config",
        "policy::proofs::policy_step_holds_on_interface_and_rank",
        155,
    ),
    (
        "sessiond-config",
        "policy::proofs::policy_step_holds_on_the_clamp_and_admission",
        100,
    ),
    (
        "sessiond-config",
        "profile::proofs::profile_finish_holds_on_any_state",
        89,
    ),
    (
        "sessiond-config",
        "profile::proofs::profile_step_holds_on_clients",
        69,
    ),
    (
        "sessiond-config",
        "profile::proofs::profile_step_holds_on_endpoints_and_uses",
        87,
    ),
    (
        "sessiond-config",
        "profile::proofs::profile_step_holds_on_grace_and_image",
        156,
    ),
    (
        "sessiond-config",
        "profile::proofs::profile_step_holds_on_log_scope",
        61,
    ),
    (
        "sessiond-config",
        "profile::proofs::profile_step_holds_on_memory",
        74,
    ),
    (
        "sessiond-config",
        "profile::proofs::profile_step_holds_on_preset_and_start",
        77,
    ),
    (
        "sessiond-config",
        "profile::proofs::profile_step_holds_on_requires",
        62,
    ),
    (
        "sessiond-config",
        "profile::proofs::profile_step_holds_on_restart",
        117,
    ),
    (
        "sessiond-config",
        "profile::proofs::profile_step_holds_on_seeds_and_on_exit",
        79,
    ),
    (
        "sessiond-config",
        "profile::proofs::profile_step_holds_on_trust",
        113,
    ),
    (
        "sessiond-config",
        "record::proofs::every_record_head_is_judged",
        67,
    ),
    (
        "sessiond-config",
        "record::proofs::every_record_leader_is_judged",
        115,
    ),
    (
        "sessiond-config",
        "record::proofs::every_record_scalar_is_judged",
        107,
    ),
    (
        "sessiond-config",
        "value::proofs::name_step_holds_from_any_word",
        65,
    ),
    (
        "sessiond-config",
        "value::proofs::names_holds_on_every_value_of_up_to_1_byte",
        63,
    ),
];

/// The weight of a harness [`WEIGHTS`] does not name: about the mean time, in
/// the same runs, of the harnesses of the split crates under the threshold.
const DEFAULT_WEIGHT_SECS: u32 = 16;

/// The verification time, in seconds, from which a harness of a split crate
/// has its own entry in [`WEIGHTS`].
const WEIGHT_THRESHOLD_SECS: u32 = 60;

/// How far a measured time may lie from its weight before the run flags it:
/// past twice the weight or under half of it, and by at least this many
/// seconds, since the runner's times vary by about a third between runs.
const WEIGHT_SLACK_SECS: u32 = 30;

/// A crate whose proof harnesses the command runs.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Harnessed
{
    /// Its package name, which `cargo kani -p` takes.
    pub(crate) package: String,
    /// Its directory, relative to the workspace root.
    pub(crate) dir: String,
    /// How many harnesses its sources declare.
    pub(crate) harnesses: usize,
}

/// The `git grep -E` pattern of a line that declares a proof harness.
const HARNESS_PATTERN: &str = r"^[[:space:]]*#\[kani::proof\]";

/// Entry point for `cargo xtask kani`.
pub fn run(ctx: &BuildContext, args: &KaniArgs) -> Result<()>
{
    if args.pin
    {
        println!("{KANI_VERSION}");
        return Ok(());
    }
    if args.plan
    {
        return plan(ctx, args);
    }
    if args.build_only
    {
        return crate::commands::kani_build::run(ctx, args);
    }
    let crates = match args.since.as_deref()
    {
        Some(base) => affected_since(&ctx.root, harnessed(&ctx.root)?, base)?
            .into_iter()
            .map(|(h, _)| h)
            .collect(),
        None => selected(harnessed(&ctx.root)?, args.component.as_deref())?,
    };
    if args.list
    {
        for harnessed in &crates
        {
            println!("{}", harnessed.package);
        }
        return Ok(());
    }
    // Only a selection can be empty, and it said why.
    if crates.is_empty()
    {
        return Ok(());
    }
    run_record::recorded(
        ctx,
        || Start::of(Kind::Proof, Source::Tree),
        || verify_crates(ctx, args, &crates),
    )
}

/// Verify the harnesses `args` picks of `crates`.
fn verify_crates(ctx: &BuildContext, args: &KaniArgs, crates: &[Harnessed]) -> Result<()>
{
    // Every process of the run is held to MEMORY_LIMIT_GIB, and the host
    // admits the run while the limits of the kani runs it holds fit its RAM
    // (xtask/README.md § Host launch rules).
    let _host = crate::host_lock::admit_kani(ctx, &args.host, MEMORY_LIMIT_GIB)?;
    let kani_version = check_version(&ctx.root)?;
    let shard = args.shard.as_deref().map(Shard::parse).transpose()?;
    // The key is taken before Kani runs, so it names the inputs verified.
    let pass = match (&args.pass_record, shard, crates)
    {
        (Some(dir), Some(shard), [harnessed]) =>
        {
            let workspace = Workspace::load(&ctx.root)?;
            let files = key_files(&workspace, harnessed, &tracked_files(&ctx.root)?)?;
            let digest = input_digest(&ctx.root, &files, &key_view(&workspace, harnessed)?)?;
            Some((dir, PassKey::new(harnessed, shard, &kani_version, &digest)))
        }
        (Some(_), _, _) => bail!("Kani: --pass-record needs one crate and --shard"),
        _ => None,
    };
    let reused = match (&pass, args.reuse_parts)
    {
        (Some((_, key)), true) => stored_parts(&ctx.root, key),
        _ => Vec::new(),
    };
    let mut part = pass.as_ref().map(|(dir, key)| Part::new(dir, key));
    if let Some(part) = part.as_mut()
    {
        for (harness, run) in &reused
        {
            part.carry(harness, *run);
        }
    }
    let (failed, outcomes, asked) = prove(
        &ctx.root,
        crates,
        args.harness.as_deref(),
        shard,
        &reused,
        part.as_mut(),
    );
    record_parts(&ctx.root, crates, &outcomes)?;
    if let Some(shard) = shard
    {
        let proved = outcomes
            .iter()
            .filter(|(_, o)| o.verdict == Verdict::Passed)
            .count();
        step(&format!(
            "Kani: shard harnesses, shard={shard} listed={} reused={} proved={proved} failed={}",
            asked.len(),
            asked
                .iter()
                .filter(|name| reused.iter().any(|(r, _)| &r == name))
                .count(),
            outcomes.len().saturating_sub(proved)
        ));
    }
    print_closing(&outcomes, shard);
    if !failed.is_empty()
    {
        bail!("{}", failed.join("\n"));
    }
    if let Some((dir, key)) = pass
    {
        record_pass(dir, &key, &asked, &reused, &outcomes)?;
    }
    Ok(())
}

/// Add each harness's outcome to the command's record, as its package and its
/// path, with the unwind bound its source gives it.
fn record_parts(root: &Path, crates: &[Harnessed], outcomes: &[(String, Outcome)]) -> Result<()>
{
    let files = tracked_files(root)?;
    for harnessed in crates
    {
        let of_crate: Vec<&Outcome> = outcomes
            .iter()
            .filter(|(package, _)| *package == harnessed.package)
            .map(|(_, outcome)| outcome)
            .collect();
        if of_crate.is_empty()
        {
            continue;
        }
        let sources: Vec<String> = files
            .iter()
            .filter(|f| affected::under(f, &harnessed.dir))
            .filter(|f| Path::new(f).extension().is_some_and(|e| e == "rs"))
            .filter_map(|f| std::fs::read_to_string(root.join(f)).ok())
            .collect();
        for outcome in of_crate
        {
            let name = outcome.harness.rsplit("::").next().unwrap_or_default();
            let bound = match unwind_bounds(&sources, name)
            {
                bounds if bounds.is_empty() => "no unwind bound".to_owned(),
                bounds => format!("unwind {}", bounds.join(" or ")),
            };
            run_record::part(run_record::Part {
                name: format!("{} {}", harnessed.package, outcome.harness),
                outcome: if outcome.verdict == Verdict::Passed
                {
                    run_record::PASS.to_owned()
                }
                else
                {
                    outcome.verdict.label().to_owned()
                },
                ms: outcome
                    .seconds
                    .and_then(|s| std::time::Duration::try_from_secs_f64(s).ok())
                    .and_then(|d| u64::try_from(d.as_millis()).ok()),
                count: None,
                note: Some(match &outcome.detail
                {
                    Some(detail) => format!("{bound}, {detail}"),
                    None => bound,
                }),
            });
        }
    }
    Ok(())
}

/// The bounds the `#[kani::unwind(..)]` attributes of the harnesses named
/// `name` in `sources` give, each once, in order: one, unless harnesses of
/// several modules share the name.
fn unwind_bounds(sources: &[String], name: &str) -> Vec<String>
{
    let declared = format!("fn {name}(");
    let mut bounds: Vec<String> = Vec::new();
    for source in sources
    {
        let lines: Vec<&str> = source.lines().map(str::trim).collect();
        for (at, _) in lines
            .iter()
            .enumerate()
            .filter(|(_, line)| line.split_once(declared.as_str()).is_some())
        {
            let bound = lines
                .get(..at)
                .unwrap_or_default()
                .iter()
                .rev()
                .take_while(|line| line.starts_with('#') || line.starts_with("//"))
                .find_map(|line| {
                    line.strip_prefix("#[kani::unwind(")
                        .and_then(|rest| rest.strip_suffix(")]"))
                });
            if let Some(bound) = bound
                && !bounds.iter().any(|b| b == bound)
            {
                bounds.push(bound.to_owned());
            }
        }
    }
    bounds
}

/// Run Kani over each of `crates` ([`verify`]), on the harnesses
/// [`filter`] picks for `harness` and `shard` less those of `reused`,
/// skipping a crate none of whose picked harnesses is left, and add each
/// harness that passes to `part` as its outcome becomes final. Returns the
/// failure of each crate, every outcome, and the harnesses the shard lists,
/// reused ones included.
fn prove(
    root: &Path,
    crates: &[Harnessed],
    harness: Option<&str>,
    shard: Option<Shard>,
    reused: &[(String, u64)],
    mut part: Option<&mut Part>,
) -> (Vec<String>, Vec<(String, Outcome)>, Vec<String>)
{
    let mut failed = Vec::new();
    let mut outcomes = Vec::new();
    let mut asked = Vec::new();
    for harnessed in crates
    {
        let run = filter(root, harnessed, harness, shard).and_then(|filter| {
            let filter = match filter
            {
                Filter::Exact(names) =>
                {
                    asked.extend(names.iter().cloned());
                    let left: Vec<String> = names
                        .into_iter()
                        .filter(|name| !reused.iter().any(|(r, _)| r == name))
                        .collect();
                    if left.is_empty()
                    {
                        return Ok(());
                    }
                    Filter::Exact(left)
                }
                filter @ (Filter::All | Filter::Harness(_)) => filter,
            };
            verify(root, harnessed, &filter, &mut outcomes, &mut |outcome| {
                if let Some(part) = part.as_mut()
                {
                    part.add(outcome);
                }
            })
        });
        if let Err(e) = run
        {
            failed.push(format!("{e:#}"));
        }
    }
    (failed, outcomes, asked)
}

/// Write the record of `key`'s pass to `dir`, as the file the pass is
/// stored as, when the shard holds a harness and every one of `asked`, the
/// shard's, either passed in this run or is one of `reused` (a harness a
/// stored part of the key records as passed, with the run that proved it);
/// otherwise write nothing, so CI stores no pass. Fails when the harnesses
/// judged are not exactly those of `asked` that `reused` does not hold,
/// since the key names the shard and not the harnesses that ran.
fn record_pass(
    dir: &Path,
    key: &PassKey,
    asked: &[String],
    reused: &[(String, u64)],
    outcomes: &[(String, Outcome)],
) -> Result<()>
{
    let reused: Vec<(String, u64)> = reused
        .iter()
        .filter(|(name, _)| asked.contains(name))
        .cloned()
        .collect();
    let left: Vec<String> = asked
        .iter()
        .filter(|name| !reused.iter().any(|(r, _)| r == *name))
        .cloned()
        .collect();
    let (missing, extra) = harness_difference(&left, outcomes);
    if !missing.is_empty() || !extra.is_empty()
    {
        bail!(
            "Kani: verified harnesses differ from the shard's, missing={} extra={}",
            missing.join(","),
            extra.join(",")
        );
    }
    if asked.is_empty() || outcomes.iter().any(|(_, o)| o.verdict != Verdict::Passed)
    {
        step(&format!(
            "Kani: no pass recorded, harnesses={}",
            outcomes.len()
        ));
        return Ok(());
    }
    std::fs::create_dir_all(dir).with_context(|| format!("creating {}", dir.display()))?;
    let path = dir.join(format!("{}.txt", key.name()));
    std::fs::write(&path, key.record(outcomes, &reused))
        .with_context(|| format!("writing {}", path.display()))?;
    step(&format!("Kani: pass recorded, pass={}", key.name()));
    Ok(())
}

/// The harnesses of `asked` that `outcomes` does not judge, and those it
/// judges that `asked` does not hold, each sorted.
fn harness_difference(
    asked: &[String],
    outcomes: &[(String, Outcome)],
) -> (Vec<String>, Vec<String>)
{
    let mut missing: Vec<String> = asked
        .iter()
        .filter(|name| !outcomes.iter().any(|(_, o)| &o.harness == *name))
        .cloned()
        .collect();
    let mut extra: Vec<String> = outcomes
        .iter()
        .map(|(_, o)| o.harness.clone())
        .filter(|name| !asked.contains(name))
        .collect();
    missing.sort();
    extra.sort();
    (missing, extra)
}

/// The crates a run verifies: every crate that holds a harness, or the one
/// `--component` names.
pub(crate) fn selected(crates: Vec<Harnessed>, component: Option<&str>) -> Result<Vec<Harnessed>>
{
    let Some(name) = component
    else
    {
        return Ok(crates);
    };
    let names = crates
        .iter()
        .map(|h| h.package.as_str())
        .collect::<Vec<_>>()
        .join(", ");
    crates
        .into_iter()
        .find(|h| h.package == name)
        .map(|h| vec![h])
        .ok_or_else(|| {
            err!(
                "`{name}` is not a crate with proof harnesses; the crates that hold one are {names}"
            )
        })
}

/// Why a crate was selected.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum Reason
{
    /// The change touches this input of every crate's verification.
    BuildWide(String),
    /// The change touches an input of the crate's build.
    Input(Input),
    /// The change touches a workspace file of [`SHARED`] and moves the
    /// crate's share of it ([`share`]).
    Share(String),
    /// The change touches the workflow that calls the jobs, and the crate
    /// holds the fewest harnesses: its jobs run whatever passes are stored.
    /// Only a `--since` selection gives it; the workflow's own runs pass no
    /// `--since` ([`KANI_JOB`]).
    Job(String),
}

impl Reason
{
    /// The reason as the selection's report gives it for `crate_name`.
    pub(crate) fn describe(&self, crate_name: &str) -> String
    {
        match self
        {
            Self::BuildWide(file) => format!("{file} is an input of every crate's verification"),
            Self::Input(Input { file, package }) if package == crate_name =>
            {
                format!("{file} is an input of the crate")
            }
            Self::Input(Input { file, package }) =>
            {
                format!("{file} is an input of {package}, which the crate depends on")
            }
            Self::Share(file) => format!("{file} changes the crate's share of it"),
            Self::Job(file) => format!(
                "{file} calls the jobs, and the crate holds the fewest harnesses, so its jobs run \
                 whatever passes are stored"
            ),
        }
    }
}

/// Each crate of `crates` the change to `changed` can affect in
/// `workspace`, with the first reason found, in the order of `crates`:
/// every crate when a changed file is an input of every verification
/// ([`affected::WORKSPACE_WIDE`], [`KANI_INPUTS`]) taken whole, else each
/// crate with a changed input of its build, or with a changed file of
/// [`SHARED`] for which `moved` says the crate's share of it moved, and,
/// when the change touches [`KANI_JOB`], the first crate with the fewest
/// harnesses, for that reason whatever other reason it has, so the plan runs
/// its jobs whatever passes are stored. Fails naming a crate that is no
/// workspace package, or when `moved` fails.
fn affected_crates(
    crates: Vec<Harnessed>,
    workspace: &Workspace,
    changed: &[String],
    moved: &dyn Fn(&str, &Harnessed) -> Result<bool>,
) -> Result<Vec<(Harnessed, Reason)>>
{
    let fewest = crates.iter().min_by_key(|h| h.harnesses).cloned();
    let mut selected = Vec::new();
    let whole: Vec<&str> = every_verification()
        .into_iter()
        .filter(|f| !SHARED.contains(f))
        .collect();
    let shared: Vec<&String> = changed
        .iter()
        .filter(|f| SHARED.contains(&f.as_str()))
        .collect();
    if let Some(file) = affected::first_under(changed, &whole)
    {
        selected.extend(
            crates
                .into_iter()
                .map(|h| (h, Reason::BuildWide(file.clone()))),
        );
    }
    else
    {
        for harnessed in crates
        {
            let input = workspace
                .first_input(&harnessed.dir, changed)
                .with_context(|| format!("{} holds a proof harness", harnessed.package))?;
            if let Some(input) = input
            {
                selected.push((harnessed, Reason::Input(input)));
                continue;
            }
            for file in &shared
            {
                if moved(file, &harnessed)?
                {
                    selected.push((harnessed, Reason::Share((*file).clone())));
                    break;
                }
            }
        }
    }
    if let (Some(file), Some(fewest)) = (affected::first_under(changed, KANI_JOB), fewest)
    {
        let job = Reason::Job(file.clone());
        match selected.iter_mut().find(|(h, _)| h.dir == fewest.dir)
        {
            Some((_, reason)) => *reason = job,
            None => selected.push((fewest, job)),
        }
    }
    Ok(selected)
}

/// The crates of `crates` the change from `base` to the working tree can
/// affect, each with why, reported on stderr, or a line saying that none is,
/// so `--list` prints the packages alone on stdout.
fn affected_since(
    root: &Path,
    crates: Vec<Harnessed>,
    base: &str,
) -> Result<Vec<(Harnessed, Option<Reason>)>>
{
    let changed = affected::changed_files(root, base)?;
    let picked = affected_by(root, crates, &Workspace::load(root)?, base, &changed)?;
    eprintln!(
        "==> Kani: the crates the change since {base} can affect ({} file(s) changed)",
        changed.len()
    );
    if picked.is_empty()
    {
        eprintln!("{}", none_affected(&changed));
    }
    for (harnessed, reason) in &picked
    {
        eprintln!(
            "{}: {}",
            harnessed.package,
            reason.describe(&harnessed.package)
        );
    }
    Ok(picked.into_iter().map(|(h, r)| (h, Some(r))).collect())
}

/// The crates of `crates` the files `changed`, of the change from `base` to
/// the working tree, can affect in `workspace`, each with why
/// ([`affected_crates`]), a crate's share of a file of [`SHARED`] compared
/// between the merge base and the working tree.
pub(crate) fn affected_by(
    root: &Path,
    crates: Vec<Harnessed>,
    workspace: &Workspace,
    base: &str,
    changed: &[String],
) -> Result<Vec<(Harnessed, Reason)>>
{
    let merge_base = affected::merge_base(root, base)?;
    let moved = |file: &str, harnessed: &Harnessed| -> Result<bool> {
        let then = affected::git(root, &["show", &format!("{merge_base}:{file}")]).ok();
        let now = std::fs::read_to_string(root.join(file)).ok();
        let view = |text: Option<String>| {
            text.map(|text| share(file, &text, &harnessed.package).ok_or(text))
        };
        Ok(view(then) != view(now))
    };
    affected_crates(crates, workspace, changed, &moved)
}

/// The line `affected_since` prints when the change to `changed` selects
/// no crate, saying why: no changed file is an input of every crate's
/// verification taken whole or of a crate that holds a harness, and, for each
/// changed file of [`SHARED`], no such crate's share of it moved.
fn none_affected(changed: &[String]) -> String
{
    let shared: Vec<&str> = changed
        .iter()
        .map(String::as_str)
        .filter(|f| SHARED.contains(f))
        .collect();
    let moved = if shared.is_empty()
    {
        String::new()
    }
    else
    {
        format!(
            ", and no such crate's share of {} moved",
            shared.join(" or ")
        )
    };
    format!(
        "none: no changed file is an input of every crate's verification taken whole or of a \
         crate that holds a harness{moved}, so no harness is verified"
    )
}

// ── Shards and the plan ───────────────────────────────────────────────────────

/// One part of a crate's harnesses: of Kani's list of them, each once, the
/// ones a deal by weight gives the part `index` of `count`. The deal takes
/// the harnesses heaviest first, by path among equal weights, and gives each
/// to the part whose weights sum least so far, the lowest-numbered among
/// equals, so the parts' sums of time stay close whatever the order of the
/// harnesses' paths. The parts of one `count` take every harness exactly once
/// between them, whatever order Kani lists them in, and depend on nothing but
/// the paths and the weights, so every job of a run deals alike. With equal
/// weights the deal is every `count`-th harness by path from the
/// `index`-th.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Shard
{
    /// Which part, from 1.
    index: usize,
    /// How many parts.
    count: usize,
}

impl Shard
{
    /// The shard `K/N` names, `1 <= K <= N`.
    fn parse(text: &str) -> Result<Self>
    {
        let parsed = text
            .split_once('/')
            .and_then(|(k, n)| Some((k.parse::<usize>().ok()?, n.parse::<usize>().ok()?)));
        match parsed
        {
            Some((index, count)) if index >= 1 && index <= count => Ok(Self { index, count }),
            _ => bail!("--shard takes K/N with 1 <= K <= N, not {text}"),
        }
    }

    /// The part of `names` this shard takes, sorted, each harness weighing
    /// what `weight` gives for its path.
    fn of(self, names: &[String], weight: impl Fn(&str) -> u32) -> Vec<String>
    {
        let mut dealt: Vec<(u32, String)> = names.iter().map(|n| (weight(n), n.clone())).collect();
        dealt.sort_by(|(wa, a), (wb, b)| wb.cmp(wa).then_with(|| a.cmp(b)));
        dealt.dedup_by(|(_, a), (_, b)| a == b);
        let mut sums = vec![0u64; self.count];
        let first = self.index.saturating_sub(1);
        let mut part = Vec::new();
        for (w, name) in dealt
        {
            // The first of equal sums, so the lowest-numbered part.
            let Some((lightest, sum)) = sums.iter_mut().enumerate().min_by_key(|(_, sum)| **sum)
            else
            {
                break;
            };
            *sum = sum.saturating_add(u64::from(w));
            if lightest == first
            {
                part.push(name);
            }
        }
        part.sort();
        part
    }
}

impl std::fmt::Display for Shard
{
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result
    {
        write!(f, "{}/{}", self.index, self.count)
    }
}

/// `--plan`: print the jobs CI's matrix runs for the crates the run selects
/// (every crate, or with `--since` the ones the change can affect), one line
/// each, and with `--github-output` append the matrix to the workflow's
/// outputs.
fn plan(ctx: &BuildContext, args: &KaniArgs) -> Result<()>
{
    let all = harnessed(&ctx.root)?;
    let units = plan_units(&all, SHARDS)?;
    let picked = match args.since.as_deref()
    {
        Some(base) => affected_since(&ctx.root, all, base)?,
        None => all.into_iter().map(|h| (h, None)).collect(),
    };
    let units: Vec<(String, Shard)> = units
        .into_iter()
        .filter(|(package, _)| picked.iter().any(|(h, _)| &h.package == package))
        .collect();
    let units = if args.skip_passed
    {
        unproved(&ctx.root, &picked, units)?
    }
    else
    {
        units
    };
    step(&format!("Kani: {} job(s)", units.len()));
    for (package, shard) in &units
    {
        println!("{package} {shard}");
    }
    if let Some(file) = &args.github_output
    {
        crate::commands::cells::append(file, &plan_output(&units))?;
    }
    Ok(())
}

/// The jobs of `crates`: each crate once, or once per shard when `table`
/// splits it, its shards never more than its harnesses. Fails on an entry of
/// `table` that names no crate of `crates`.
fn plan_units(crates: &[Harnessed], table: &[(&str, usize)]) -> Result<Vec<(String, Shard)>>
{
    if let Some((stale, _)) = table
        .iter()
        .find(|(package, _)| !crates.iter().any(|h| h.package == *package))
    {
        bail!("Kani: SHARDS entry {stale} holds no proof harness");
    }
    let mut units = Vec::new();
    for harnessed in crates
    {
        let count = table
            .iter()
            .find(|(package, _)| *package == harnessed.package)
            .map_or(1, |(_, count)| *count)
            .min(harnessed.harnesses)
            .max(1);
        for index in 1..=count
        {
            units.push((harnessed.package.clone(), Shard { index, count }));
        }
    }
    Ok(units)
}

/// The plan's workflow outputs (`key=value` lines for `$GITHUB_OUTPUT`): the
/// matrix of `units` as an `include` list of `package` and `shard`, and
/// whether it holds a job, since a job of an empty matrix fails.
fn plan_output(units: &[(String, Shard)]) -> String
{
    let include: Vec<String> = units
        .iter()
        .map(|(package, shard)| format!(r#"{{"package":"{package}","shard":"{shard}"}}"#))
        .collect();
    format!(
        "matrix={{\"include\":[{}]}}\nowed={}\n",
        include.join(","),
        !include.is_empty()
    )
}

/// The paths of `package`'s harnesses as Kani lists them for its test
/// build (`cargo kani list --format json`), under the memory limit. Kani
/// writes the list to `kani-list.json` in its working directory, which is a
/// directory of the package's own under `target/xtask/kani/`.
pub(crate) fn listed_harnesses(root: &Path, package: &str) -> Result<Vec<String>>
{
    let dir = root.join("target/xtask/kani/list").join(package);
    std::fs::create_dir_all(&dir).with_context(|| format!("creating {}", dir.display()))?;
    let list = dir.join("kani-list.json");
    let _ = std::fs::remove_file(&list);
    let manifest = root.join("Cargo.toml");
    let args = [
        "kani",
        "--tests",
        "-p",
        package,
        "--manifest-path",
        &manifest.to_string_lossy(),
        "list",
        "--format",
        "json",
    ]
    .map(str::to_owned)
    .to_vec();
    let status = Command::new("prlimit")
        .args(limited(args))
        .envs(KANI_ENV)
        .current_dir(&dir)
        .status()
        .context("failed to launch prlimit (util-linux), which runs cargo kani")?;
    if !status.success()
    {
        bail!("Kani: listing the harnesses of {package} failed with {status}");
    }
    let text =
        std::fs::read_to_string(&list).with_context(|| format!("reading {}", list.display()))?;
    listed_names(&text).with_context(|| format!("reading {}", list.display()))
}

/// The harness paths of a `kani-list.json`: its standard and its contract
/// harnesses, each listed under its source file.
fn listed_names(text: &str) -> Result<Vec<String>>
{
    let list = json::parse(text).map_err(|e| err!("not JSON: {e}"))?;
    let mut names = Vec::new();
    for kind in ["standard-harnesses", "contract-harnesses"]
    {
        let Some(json::Value::Object(files)) = list.get(kind)
        else
        {
            bail!("no {kind} object");
        };
        for harnesses in files.values()
        {
            let json::Value::Array(harnesses) = harnesses
            else
            {
                bail!("a {kind} entry is not a list");
            };
            for harness in harnesses
            {
                let name = harness
                    .as_str()
                    .ok_or_else(|| err!("a {kind} name is not a string"))?;
                names.push(name.to_owned());
            }
        }
    }
    Ok(names)
}

// ── Stored passes ─────────────────────────────────────────────────────────────

/// The version of the pass key's scheme: which fields [`PassKey::key`]
/// feeds, in what order and form. A change to the scheme moves it, so no pass
/// stored under an older scheme matches a newer key.
const PASS_SCHEME: u32 = 2;

/// The name of a stored pass, before its key: CI stores the pass of a job
/// whose harnesses all passed as the workflow artifact of this name
/// (docs/testing.md § Bounded verification).
const PASS_PREFIX: &str = "kani-pass-";

/// The name of a stored part, before its key: CI stores the record of the
/// harnesses that passed in a job that did not pass whole as the workflow
/// artifact of this name ([`Part`]).
const PART_PREFIX: &str = "kani-part-";

/// How many of a key's stored parts, newest first, a job reads.
const PARTS_READ: usize = 5;

/// How many hex digits of the SHA-512 of a pass key's fields its key keeps:
/// 256 bits.
const KEY_DIGITS: usize = 64;

/// Everything a job's verdict depends on: the crate and the part of its
/// harnesses it verifies, the Kani release, the arguments and the memory
/// limit it runs `cargo kani` with, and the content of every file
/// [`key_files`] gives, which [`input_digest`] reads. Two jobs with one key
/// verify the same harnesses of the same code with the same tool, so a pass
/// of one stands for the other.
#[derive(Clone, Debug, PartialEq, Eq)]
struct PassKey
{
    package: String,
    shard: Shard,
    /// The release `cargo kani --version` names: the pin, which the run
    /// checks the installed release against before it verifies.
    kani_version: String,
    /// The arguments of [`kani_args`] for the whole crate, the time limit
    /// among them; the shard's harnesses follow from `shard` and the inputs.
    args: Vec<String>,
    memory_limit_gib: u64,
    /// The digest of the input files ([`input_digest`]), in hex.
    inputs: String,
    /// How many input files the digest covers.
    files: usize,
}

impl PassKey
{
    /// The key of the job that verifies `shard` of `harnessed` with Kani
    /// `kani_version`, whose input files give `inputs`.
    fn new(
        harnessed: &Harnessed,
        shard: Shard,
        kani_version: &str,
        inputs: &(String, usize),
    ) -> Self
    {
        Self {
            package: harnessed.package.clone(),
            shard,
            kani_version: kani_version.to_owned(),
            args: kani_args(&harnessed.package, &Filter::All),
            memory_limit_gib: MEMORY_LIMIT_GIB,
            inputs: inputs.0.clone(),
            files: inputs.1,
        }
    }

    /// The key: the first [`KEY_DIGITS`] hex digits of the SHA-512 of the
    /// scheme and every field, each after its length.
    fn key(&self) -> String
    {
        self.key_of_scheme(PASS_SCHEME)
    }

    /// The key under the scheme numbered `scheme`.
    fn key_of_scheme(&self, scheme: u32) -> String
    {
        let mut hasher = crypto::Sha512::new();
        let mut feed = |bytes: &[u8]| {
            hasher.update(&u64::try_from(bytes.len()).unwrap_or(u64::MAX).to_le_bytes());
            hasher.update(bytes);
        };
        feed(&scheme.to_le_bytes());
        feed(self.package.as_bytes());
        feed(self.shard.to_string().as_bytes());
        feed(self.kani_version.as_bytes());
        feed(
            &u64::try_from(self.args.len())
                .unwrap_or(u64::MAX)
                .to_le_bytes(),
        );
        for arg in &self.args
        {
            feed(arg.as_bytes());
        }
        feed(&self.memory_limit_gib.to_le_bytes());
        feed(self.inputs.as_bytes());
        feed(&u64::try_from(self.files).unwrap_or(u64::MAX).to_le_bytes());
        let mut hex = hex_of(&hasher.finalize());
        hex.truncate(KEY_DIGITS);
        hex
    }

    /// The name the pass of this key is stored under.
    fn name(&self) -> String
    {
        format!("{PASS_PREFIX}{}", self.key())
    }

    /// The name the passed harnesses of a job with this key are stored under
    /// when the job did not pass whole ([`Part`]).
    fn part_name(&self) -> String
    {
        format!("{PART_PREFIX}{}", self.key())
    }

    /// The record a stored pass holds, for whoever audits it: every field of
    /// the key, the run that proved it (from the environment GitHub Actions
    /// gives a job, "-" outside one), each harness this run proved with its
    /// time, and each of `reused` with the run whose stored part holds it.
    /// Nothing reads it to decide: the name is the claim.
    fn record(&self, outcomes: &[(String, Outcome)], reused: &[(String, u64)]) -> String
    {
        let mut record = self.header(&self.name());
        let _ = writeln!(
            record,
            "harnesses: {}\nproved: {}\nreused: {}",
            outcomes.len().saturating_add(reused.len()),
            outcomes.len(),
            reused.len()
        );
        record.push_str(&outcome_table(outcomes));
        for (harness, run) in reused
        {
            let _ = writeln!(record, "REUSED  run={run}  {}: {harness}", self.package);
        }
        record
    }

    /// The lines that open a record named `name` of this key: every field of
    /// the key and the run that writes it.
    fn header(&self, name: &str) -> String
    {
        let env = |name: &str| std::env::var(name).unwrap_or_else(|_| "-".to_owned());
        format!(
            "name: {name}\npackage: {}\nshard: {}\nscheme: {PASS_SCHEME}\nkani: {}\narguments: {}\n\
             memory limit: {} GiB\ninputs: {} files, sha512 {}\nrepository: {}\n\
             run: {} attempt {}\nhead: {}\nref: {}\n",
            self.package,
            self.shard,
            self.kani_version,
            self.args.join(" "),
            self.memory_limit_gib,
            self.files,
            self.inputs,
            env("GITHUB_REPOSITORY"),
            env("GITHUB_RUN_ID"),
            env("GITHUB_RUN_ATTEMPT"),
            env("GITHUB_SHA"),
            env("GITHUB_REF"),
        )
    }
}

/// The record of the harnesses of one job that passed, written to
/// `<dir>/kani-part-<key>.txt` as each passes, so a job cancelled or failed
/// before its end leaves the proofs it finished: the key's header
/// ([`PassKey::header`]), then one `reused: <harness> run=<run>` line for
/// each harness the job reused from a stored part, and one
/// `passed: <harness>` line for each harness that passed in it. CI
/// stores it when the job does not pass whole, and a later job with the key
/// proves only the harnesses no stored part holds ([`stored_parts`]).
struct Part
{
    path: std::path::PathBuf,
    header: String,
    /// Whether the file holds the header: it is written with the first
    /// harness, so a job in which none passed leaves no part.
    begun: bool,
}

impl Part
{
    /// The part of the job with `key`, in `dir`.
    fn new(dir: &Path, key: &PassKey) -> Self
    {
        let name = key.part_name();
        Self {
            path: dir.join(format!("{name}.txt")),
            header: key.header(&name),
            begun: false,
        }
    }

    /// Add `outcome`, which no later line of Kani's output can change, when
    /// it passed.
    fn add(&mut self, outcome: &Outcome)
    {
        if outcome.verdict == Verdict::Passed
        {
            self.write(&format!("passed: {}\n", outcome.harness));
        }
    }

    /// Add `harness`, which the stored part of run `run` holds, so this
    /// part holds every harness of the key known to pass, however many runs
    /// proved them.
    fn carry(&mut self, harness: &str, run: u64)
    {
        self.write(&format!("reused: {harness} run={run}\n"));
    }

    /// Append `line`, after the header when the file has none. A failed
    /// write loses the part, never a verdict, so it is reported and the run
    /// goes on.
    fn write(&mut self, line: &str)
    {
        let written = if self.begun
        {
            std::fs::OpenOptions::new()
                .append(true)
                .open(&self.path)
                .and_then(|mut file| std::io::Write::write_all(&mut file, line.as_bytes()))
        }
        else
        {
            self.path
                .parent()
                .map_or(Ok(()), std::fs::create_dir_all)
                .and_then(|()| std::fs::write(&self.path, format!("{}{line}", self.header)))
        };
        match written
        {
            Ok(()) => self.begun = true,
            Err(e) => eprintln!(
                "Kani: part not written, path={} error={e}",
                self.path.display()
            ),
        }
    }
}

/// The harnesses the part `text` records as passed, each with the run that
/// proved it when the part carries it from an earlier part (`None`: the run
/// that stored the part), when its first line names it `name`; `None`
/// otherwise.
fn part_harnesses(text: &str, name: &str) -> Option<Vec<(String, Option<u64>)>>
{
    let mut lines = text.lines();
    (lines.next()? == format!("name: {name}")).then(|| {
        lines
            .filter_map(|line| {
                if let Some(harness) = line.strip_prefix("passed: ")
                {
                    return Some((harness.to_owned(), None));
                }
                let (harness, run) = line.strip_prefix("reused: ")?.rsplit_once(" run=")?;
                Some((harness.to_owned(), Some(run.parse().ok()?)))
            })
            .collect()
    })
}

/// `bytes` in lower-case hex.
fn hex_of(bytes: &[u8]) -> String
{
    let mut hex = String::with_capacity(bytes.len().saturating_mul(2));
    for byte in bytes
    {
        let _ = write!(hex, "{byte:02x}");
    }
    hex
}

/// The inputs of every crate's verification: those of every build
/// ([`affected::WORKSPACE_WIDE`]) and [`KANI_INPUTS`].
fn every_verification() -> Vec<&'static str>
{
    affected::WORKSPACE_WIDE
        .iter()
        .chain(KANI_INPUTS)
        .copied()
        .collect()
}

/// The inputs of every build that enter a crate's key, and decide whether a
/// change selects it, as the crate's share of them ([`share`]) rather than
/// whole: a change to the rest of the file moves no build of the crate.
const SHARED: &[&str] = &["Cargo.lock", "Cargo.toml"];

/// The share of the workspace file `file` (a path of [`SHARED`], its
/// content `text`) that the build of `package` reads, or `None` when
/// `file` is not one of them or its share cannot be taken, and the whole
/// file is the input: of `Cargo.lock`, [`lock_share`]; of `Cargo.toml`,
/// [`manifest_share`].
fn share(file: &str, text: &str, package: &str) -> Option<String>
{
    match file
    {
        "Cargo.lock" => lock_share(text, package),
        "Cargo.toml" => manifest_share(text),
        _ => None,
    }
}

/// One `[[package]]` entry of a lock file.
struct Locked<'a>
{
    name: &'a str,
    version: &'a str,
    /// Its `source`; `None` for a path package of the workspace.
    source: Option<&'a str>,
    /// Its `dependencies`, each `name`, `name version` or
    /// `name version (source)`.
    dependencies: Vec<&'a str>,
    /// Its lines, as the lock gives them.
    text: String,
}

/// The share of the lock file `text` that the build of `package` reads:
/// the lines before its first table (the format `version`), its
/// `[metadata]` table, and the `[[package]]` entries of the packages the
/// lock's dependency edges reach from `package`'s, each as the lock gives
/// it. The lock lists every edge of every kind (normal, build, dev) on every
/// target, so the packages reached are all that any build of `package`
/// resolves. `[[patch.unused]]` entries, patches no package resolves to,
/// are left out. `None`, so the whole file is the input, when the lock holds
/// another table, an entry with a key other than `name`, `version`,
/// `source`, `checksum` and `dependencies`, no path package named
/// `package` or more than one, or a dependency that names no entry, or more
/// than one.
fn lock_share(text: &str, package: &str) -> Option<String>
{
    let (mut kept, entries) = parse_lock(text)?;
    let mut root = entries
        .iter()
        .enumerate()
        .filter(|(_, e)| e.name == package && e.source.is_none());
    let (first, _) = root.next()?;
    if root.next().is_some()
    {
        return None;
    }
    let mut reached = vec![first];
    let mut next = 0;
    while let Some(&at) = reached.get(next)
    {
        next = next.saturating_add(1);
        for dependency in &entries.get(at)?.dependencies
        {
            let found = locked_entry(&entries, dependency)?;
            if !reached.contains(&found)
            {
                reached.push(found);
            }
        }
    }
    reached.sort_unstable();
    for at in reached
    {
        kept.push_str("[[package]]\n");
        kept.push_str(&entries.get(at)?.text);
    }
    Some(kept)
}

/// The lock file `text` read as [`lock_share`] reads it: the lines it keeps
/// whatever the package (those before the first table, and `[metadata]`),
/// and every `[[package]]` entry; `None` for a lock it cannot read.
fn parse_lock(text: &str) -> Option<(String, Vec<Locked<'_>>)>
{
    let mut kept = String::new();
    let mut entries: Vec<Locked<'_>> = Vec::new();
    let mut table: Option<&str> = None;
    let mut lines = text.lines();
    while let Some(line) = lines.next()
    {
        if line.starts_with('[')
        {
            table = Some(line.trim());
            match line.trim()
            {
                "[[package]]" => entries.push(Locked {
                    name: "",
                    version: "",
                    source: None,
                    dependencies: Vec::new(),
                    text: String::new(),
                }),
                "[metadata]" =>
                {
                    kept.push_str(line);
                    kept.push('\n');
                }
                "[[patch.unused]]" =>
                {}
                _ => return None,
            }
            continue;
        }
        match table
        {
            None | Some("[metadata]") =>
            {
                kept.push_str(line);
                kept.push('\n');
            }
            Some("[[package]]") =>
            {
                // A blank line separates entries and is no part of one.
                if line.trim().is_empty()
                {
                    continue;
                }
                let entry = entries.last_mut()?;
                entry.text.push_str(line);
                entry.text.push('\n');
                let (key, value) = line.split_once('=')?;
                let value = value.trim();
                match key.trim()
                {
                    "name" => entry.name = unquoted(value)?,
                    "version" => entry.version = unquoted(value)?,
                    "source" => entry.source = Some(unquoted(value)?),
                    "checksum" =>
                    {}
                    "dependencies" if value == "[]" =>
                    {}
                    "dependencies" if value == "[" =>
                    {
                        loop
                        {
                            let item = lines.next()?;
                            entry.text.push_str(item);
                            entry.text.push('\n');
                            if item.trim() == "]"
                            {
                                break;
                            }
                            let item = item.trim().strip_suffix(',')?;
                            entry.dependencies.push(unquoted(item)?);
                        }
                    }
                    _ => return None,
                }
            }
            _ =>
            {}
        }
    }
    Some((kept, entries))
}

/// The index in `entries` of the one entry the dependency `dependency`
/// (`name`, `name version` or `name version (source)`) names, or `None`
/// when none or several match.
fn locked_entry(entries: &[Locked<'_>], dependency: &str) -> Option<usize>
{
    let mut parts = dependency.splitn(3, ' ');
    let name = parts.next()?;
    let version = parts.next();
    let source = match parts.next()
    {
        Some(source) => Some(source.strip_prefix('(')?.strip_suffix(')')?),
        None => None,
    };
    let mut matching = entries.iter().enumerate().filter(|(_, e)| {
        e.name == name
            && version.is_none_or(|v| v == e.version)
            && source.is_none_or(|s| Some(s) == e.source)
    });
    let (found, _) = matching.next()?;
    matching.next().is_none().then_some(found)
}

/// The text inside the double quotes of `value`, which holds no other
/// quote or backslash.
fn unquoted(value: &str) -> Option<&str>
{
    let inner = value.strip_prefix('"')?.strip_suffix('"')?;
    (!inner.contains(['"', '\\'])).then_some(inner)
}

/// The share of the workspace manifest `text` that a crate's build reads:
/// the manifest without the `members` and `default-members` arrays of its
/// `[workspace]` table, every other line kept (`[workspace.dependencies]`,
/// `[patch]`, the profiles, the lints, `exclude`, comments). A member's
/// build with `-p` reads the member list only for which packages are
/// members: a path dependency inside the workspace is a member whatever the
/// list says, and what the list adds to the build's resolution lies in the
/// lock file, whose share the key holds ([`lock_share`]). That holds while
/// Cargo gives a member no setting through the list; a setting keyed by a
/// member is a table of its own (`[profile.<p>.package.<name>]`), kept.
/// `None`, so the whole file is the input, when the `[workspace]` table
/// holds no `members` array, or either array is not one quoted path an item,
/// one a line or all on its line, with no other text but a comment.
fn manifest_share(text: &str) -> Option<String>
{
    let mut kept = String::new();
    let mut table = "";
    let mut members = false;
    let mut lines = text.lines();
    while let Some(line) = lines.next()
    {
        let code = line.split('#').next().unwrap_or_default().trim();
        if code.starts_with('[') && !code.contains('=')
        {
            table = code;
        }
        else if table == "[workspace]"
            && let Some((key, value)) = code.split_once('=')
            && matches!(key.trim(), "members" | "default-members")
        {
            members |= key.trim() == "members";
            let value = value.trim();
            if value == "["
            {
                loop
                {
                    let item = lines.next()?;
                    let item = item.split('#').next().unwrap_or_default().trim();
                    if item == "]"
                    {
                        break;
                    }
                    if !item.is_empty()
                    {
                        unquoted(item.strip_suffix(',').unwrap_or(item))?;
                    }
                }
            }
            else
            {
                let inner = value.strip_prefix('[')?.strip_suffix(']')?;
                for item in inner.split(',').map(str::trim).filter(|i| !i.is_empty())
                {
                    unquoted(item)?;
                }
            }
            continue;
        }
        kept.push_str(line);
        kept.push('\n');
    }
    members.then_some(kept)
}

/// The view of an input file that `harnessed`'s key takes ([`input_digest`]):
/// its share ([`share`]) for a file of [`SHARED`] that no source of the
/// crate's closure reads (`include!`, `include_str!`, `include_bytes!` or
/// `#[path]`), and the whole file otherwise, so a file a source reads whole,
/// whose change selects the crate as an input of its build, moves its key
/// with any change. Fails when no workspace package lies in the crate's
/// directory.
fn key_view(
    workspace: &Workspace,
    harnessed: &Harnessed,
) -> Result<impl Fn(&str, &str) -> Option<String> + use<>>
{
    let mut shared = Vec::new();
    for file in SHARED
    {
        if workspace
            .first_input(&harnessed.dir, &[(*file).to_owned()])?
            .is_none()
        {
            shared.push(*file);
        }
    }
    let package = harnessed.package.clone();
    Ok(move |file: &str, text: &str| {
        if shared.contains(&file)
        {
            share(file, text, &package)
        }
        else
        {
            None
        }
    })
}

/// The files of `tracked` (paths relative to the root) that are inputs of
/// `harnessed`'s verification, sorted: the inputs of every verification
/// ([`every_verification`]) and each file [`Workspace::first_input`] counts
/// as an input of the crate's build, the tests the selection applies to a
/// changed file ([`affected_crates`]), so a file whose change selects the
/// crate is in its key and no other is.
fn key_files(
    workspace: &Workspace,
    harnessed: &Harnessed,
    tracked: &[String],
) -> Result<Vec<String>>
{
    let wide = every_verification();
    let mut files = Vec::new();
    for file in tracked
    {
        let one = std::slice::from_ref(file);
        if affected::first_under(one, &wide).is_some()
            || workspace.first_input(&harnessed.dir, one)?.is_some()
        {
            files.push(file.clone());
        }
    }
    files.sort();
    Ok(files)
}

/// The tracked files of the checkout at `root`, relative to it.
fn tracked_files(root: &Path) -> Result<Vec<String>>
{
    let listed = affected::git(root, &["ls-files", "-z"])?;
    Ok(listed
        .split('\0')
        .filter(|f| !f.is_empty())
        .map(str::to_owned)
        .collect())
}

/// The SHA-512, in hex, of `files` (paths relative to `root`) and how many
/// there are: for each, its path, then a kind byte and the file's content,
/// the share `view` gives of it (a file of [`SHARED`], [`share`]), a
/// symbolic link's target, or nothing for a file the working tree lacks, each
/// item after its length. A change to the content, the share, the path or
/// the presence of any of them changes it.
fn input_digest(
    root: &Path,
    files: &[String],
    view: &dyn Fn(&str, &str) -> Option<String>,
) -> Result<(String, usize)>
{
    let mut hasher = crypto::Sha512::new();
    let mut feed = |bytes: &[u8]| {
        hasher.update(&u64::try_from(bytes.len()).unwrap_or(u64::MAX).to_le_bytes());
        hasher.update(bytes);
    };
    for file in files
    {
        feed(file.as_bytes());
        let path = root.join(file);
        match std::fs::symlink_metadata(&path)
        {
            Ok(meta) if meta.file_type().is_symlink() =>
            {
                let target = std::fs::read_link(&path)
                    .with_context(|| format!("reading {}", path.display()))?;
                feed(b"l");
                feed(target.to_string_lossy().as_bytes());
            }
            Ok(_) =>
            {
                let content =
                    std::fs::read(&path).with_context(|| format!("reading {}", path.display()))?;
                let shared = std::str::from_utf8(&content)
                    .ok()
                    .and_then(|text| view(file, text));
                if let Some(shared) = shared
                {
                    feed(b"s");
                    feed(shared.as_bytes());
                }
                else
                {
                    feed(b"f");
                    feed(&content);
                }
            }
            Err(_) => feed(b"-"),
        }
    }
    Ok((hex_of(&hasher.finalize()), files.len()))
}

/// A pass stored by an earlier run: that run and its head.
#[derive(Clone, Debug, PartialEq, Eq)]
struct StoredPass
{
    run: u64,
    head: String,
}

/// The pass named `name` in a reply of GitHub's list of a repository's
/// artifacts: the first of [`stored`]. `None` when the reply holds none.
fn stored_pass(reply: &json::Value, name: &str) -> Option<StoredPass>
{
    stored(reply, name).into_iter().next()
}

/// The artifacts named `name` in a reply of GitHub's list of a repository's
/// artifacts (`GET /repos/{owner}/{repo}/actions/artifacts?name=<name>`),
/// in the reply's order, newest first: each of exactly that name that has
/// not expired and that a run of the repository's own code made, its head
/// repository the repository itself, so a fork's run, which can upload an
/// artifact of any name, never counts.
fn stored(reply: &json::Value, name: &str) -> Vec<StoredPass>
{
    let Some(json::Value::Array(artifacts)) = reply.get("artifacts")
    else
    {
        return Vec::new();
    };
    artifacts
        .iter()
        .filter_map(|artifact| {
            let run = artifact.get("workflow_run")?;
            let own = run.get("repository_id").and_then(json::Value::as_u64)?;
            let head = run
                .get("head_repository_id")
                .and_then(json::Value::as_u64)?;
            let named = artifact.get("name").and_then(json::Value::as_str) == Some(name);
            let live = matches!(artifact.get("expired"), Some(json::Value::Bool(false)));
            (named && live && head == own).then(|| StoredPass {
                run: run.get("id").and_then(json::Value::as_u64).unwrap_or(0),
                head: run
                    .get("head_sha")
                    .and_then(json::Value::as_str)
                    .unwrap_or("-")
                    .to_owned(),
            })
        })
        .collect()
}

/// The pass stored under `name` in the repository of the checkout at
/// `root`, asked of GitHub with `gh api`. A failed request finds none, so
/// the job runs.
fn look_up(root: &Path, name: &str) -> Option<StoredPass>
{
    stored_pass(&listed(root, name)?, name)
}

/// The harnesses the stored parts of `key` record as passed, each with the
/// run that proved it, from the newest [`PARTS_READ`] parts GitHub lists
/// ([`stored`]), each downloaded with `gh run download` and read only when
/// its first line names it. A failed request or an unreadable part gives
/// nothing, so its harnesses are proved.
fn stored_parts(root: &Path, key: &PassKey) -> Vec<(String, u64)>
{
    let name = key.part_name();
    let Some(reply) = listed(root, &name)
    else
    {
        return Vec::new();
    };
    let mut reused: Vec<(String, u64)> = Vec::new();
    for part in stored(&reply, &name).into_iter().take(PARTS_READ)
    {
        let run = part.run.to_string();
        let dir = root.join("target/xtask/kani/parts").join(&run);
        let _ = std::fs::remove_dir_all(&dir);
        let output = Command::new("gh")
            .args(["run", "download", &run, "-n", &name, "-D"])
            .arg(&dir)
            .current_dir(root)
            .output();
        match output
        {
            Ok(output) if output.status.success() =>
            {}
            Ok(output) =>
            {
                eprintln!(
                    "Kani: part download failed, name={name} run={run} status={} stderr={}",
                    output.status,
                    String::from_utf8_lossy(&output.stderr).trim()
                );
                continue;
            }
            Err(e) =>
            {
                eprintln!("Kani: part download failed, name={name} run={run} error={e}");
                continue;
            }
        }
        let text = std::fs::read_to_string(dir.join(format!("{name}.txt"))).unwrap_or_default();
        let Some(harnesses) = part_harnesses(&text, &name)
        else
        {
            eprintln!("Kani: part unreadable, name={name} run={run}");
            continue;
        };
        for (harness, run) in harnesses
        {
            if !reused.iter().any(|(h, _)| *h == harness)
            {
                reused.push((harness, run.unwrap_or(part.run)));
            }
        }
    }
    step(&format!(
        "Kani: stored parts read, name={name} harnesses={}",
        reused.len()
    ));
    reused
}

/// GitHub's list of the artifacts named `name` in the repository of the
/// checkout at `root`, asked with `gh api`; `None`, reported, when the
/// request fails.
fn listed(root: &Path, name: &str) -> Option<json::Value>
{
    let output = Command::new("gh")
        .args([
            "api",
            "-X",
            "GET",
            "repos/{owner}/{repo}/actions/artifacts",
            "-f",
            &format!("name={name}"),
            "-f",
            "per_page=100",
        ])
        .current_dir(root)
        .output();
    let reply = match output
    {
        Ok(output) if output.status.success() => output.stdout,
        Ok(output) =>
        {
            eprintln!(
                "Kani: artifact lookup failed, name={name} status={} stderr={}",
                output.status,
                String::from_utf8_lossy(&output.stderr).trim()
            );
            return None;
        }
        Err(e) =>
        {
            eprintln!("Kani: artifact lookup failed, name={name} error={e}");
            return None;
        }
    };
    match json::parse(&String::from_utf8_lossy(&reply))
    {
        Ok(reply) => Some(reply),
        Err(e) =>
        {
            eprintln!("Kani: artifact lookup failed, name={name} error={e}");
            None
        }
    }
}

/// The units of `units` no stored pass covers, each unit printed with the
/// name of its pass, and a covered one with the run that proved it.
/// `picked` holds every unit's crate, with the reason the selection picked
/// it: the units of a crate picked to run the jobs ([`Reason::Job`]) are
/// owed whatever is stored, so the jobs' steps run.
fn unproved(
    root: &Path,
    picked: &[(Harnessed, Option<Reason>)],
    units: Vec<(String, Shard)>,
) -> Result<Vec<(String, Shard)>>
{
    let workspace = Workspace::load(root)?;
    let tracked = tracked_files(root)?;
    let mut digests: Vec<(String, (String, usize))> = Vec::new();
    let mut owed = Vec::new();
    for (package, shard) in units
    {
        let (harnessed, reason) = picked
            .iter()
            .find(|(h, _)| h.package == package)
            .ok_or_else(|| err!("Kani: no harnessed crate {package}"))?;
        if !digests.iter().any(|(p, _)| *p == package)
        {
            let files = key_files(&workspace, harnessed, &tracked)?;
            let view = key_view(&workspace, harnessed)?;
            digests.push((package.clone(), input_digest(root, &files, &view)?));
        }
        let Some((_, digest)) = digests.iter().find(|(p, _)| *p == package)
        else
        {
            continue;
        };
        let name = PassKey::new(harnessed, shard, KANI_VERSION, digest).name();
        if matches!(reason, Some(Reason::Job(_)))
        {
            println!("{package} {shard}: runs the jobs, pass={name}");
            owed.push((package, shard));
        }
        else if let Some(pass) = look_up(root, &name)
        {
            println!(
                "{package} {shard}: passed, run={} head={} pass={name}",
                pass.run, pass.head
            );
        }
        else
        {
            println!("{package} {shard}: no stored pass, pass={name}");
            owed.push((package, shard));
        }
    }
    Ok(owed)
}

// ── The installed release ─────────────────────────────────────────────────────

/// How to install the pinned release.
fn install_hint() -> String
{
    format!(
        "install it with `cargo install --locked kani-verifier --version {KANI_VERSION}`, then \
         `cargo kani setup` (docs/build-system.md § Toolchain)"
    )
}

/// The release `cargo kani --version` names; fails unless it is the pinned
/// release.
pub(crate) fn check_version(root: &Path) -> Result<String>
{
    let output = Command::new("cargo")
        .args(["kani", "--version"])
        .current_dir(root)
        .output()
        .context("failed to launch cargo")?;
    if !output.status.success()
    {
        bail!(
            "`cargo kani --version` failed, so Kani is not installed: {}",
            install_hint()
        );
    }
    let stdout = String::from_utf8_lossy(&output.stdout);
    match version_mismatch(&stdout)
    {
        Some(finding) => bail!("{finding}"),
        None => Ok(reported_version(&stdout).unwrap_or(KANI_VERSION).to_owned()),
    }
}

/// The release `cargo kani --version` names in its line
/// `Kani Rust Verifier <release> (cargo plugin)`.
fn reported_version(output: &str) -> Option<&str>
{
    output
        .lines()
        .find_map(|line| line.trim().strip_prefix("Kani Rust Verifier "))
        .and_then(|rest| rest.split_whitespace().next())
}

/// Why `cargo kani --version`'s output does not name the pinned release, or
/// `None` when it does.
fn version_mismatch(output: &str) -> Option<String>
{
    match reported_version(output)
    {
        Some(version) if version == KANI_VERSION => None,
        Some(version) => Some(format!(
            "Kani {version} is installed and the pinned release is {KANI_VERSION}: {}",
            install_hint()
        )),
        None => Some(format!(
            "`cargo kani --version` names no Kani release ({:?}): {}",
            output.trim(),
            install_hint()
        )),
    }
}

// ── The harnessed crates ──────────────────────────────────────────────────────

/// Every crate that holds a proof harness: the crate of each tracked Rust
/// source that declares one, so a harness needs no registration to be run.
/// Fails when such a source lies in no crate, or in a crate whose manifest
/// names no package, since no run could verify it.
pub(crate) fn harnessed(root: &Path) -> Result<Vec<Harnessed>>
{
    let output = Command::new("git")
        .args(["grep", "-c", "-E", HARNESS_PATTERN, "--", "*.rs"])
        .current_dir(root)
        .output()
        .context("failed to launch git grep")?;
    // `git grep` exits 1 when nothing matches.
    let files = match output.status.code()
    {
        Some(0) => String::from_utf8_lossy(&output.stdout).into_owned(),
        Some(1) => String::new(),
        _ => bail!(
            "git grep failed: {}",
            String::from_utf8_lossy(&output.stderr).trim()
        ),
    };
    // Each line is `<file>:<harnesses>`.
    let files: Vec<(&str, usize)> = files
        .lines()
        .filter_map(|line| {
            let (file, count) = line.rsplit_once(':')?;
            Some((file, count.parse().ok()?))
        })
        .collect();
    harnessed_crates(&files, |dir| {
        std::fs::read_to_string(root.join(dir).join("Cargo.toml")).ok()
    })
    .map_err(|unplaced| {
        err!(
            "proof harnesses that no run would verify:\n  {}",
            unplaced.join("\n  ")
        )
    })
}

/// The crates of `files` (paths relative to the workspace root, each with
/// the number of harnesses it declares), each once with the sum of its
/// files' harnesses, in the order of their directories, read through
/// `manifest`, which gives a directory's `Cargo.toml` when it has one; or
/// each file that lies in no crate, or in one whose manifest names no
/// package.
fn harnessed_crates(
    files: &[(&str, usize)],
    manifest: impl Fn(&str) -> Option<String>,
) -> core::result::Result<Vec<Harnessed>, Vec<String>>
{
    let mut crates: Vec<Harnessed> = Vec::new();
    let mut unplaced = Vec::new();
    for &(file, harnesses) in files
    {
        let Some((dir, text)) = crate_dir(file, &manifest)
        else
        {
            unplaced.push(format!("{file} (in no crate)"));
            continue;
        };
        if let Some(known) = crates.iter_mut().find(|h| h.dir == dir)
        {
            known.harnesses = known.harnesses.saturating_add(harnesses);
            continue;
        }
        match package_name(&text)
        {
            Some(package) => crates.push(Harnessed {
                package: package.to_owned(),
                dir: dir.to_owned(),
                harnesses,
            }),
            None => unplaced.push(format!("{file} (crate {dir} names no package)")),
        }
    }
    crates.sort_by(|a, b| a.dir.cmp(&b.dir));
    if unplaced.is_empty()
    {
        Ok(crates)
    }
    else
    {
        Err(unplaced)
    }
}

/// The `name` of a manifest's `[package]` table.
fn package_name(manifest: &str) -> Option<&str>
{
    let mut in_package = false;
    for line in manifest.lines().map(str::trim)
    {
        if line.starts_with('[')
        {
            in_package = line == "[package]";
        }
        else if in_package
            && let Some(value) = line
                .strip_prefix("name")
                .map(str::trim_start)
                .and_then(|rest| rest.strip_prefix('='))
        {
            return value.trim().strip_prefix('"')?.strip_suffix('"');
        }
    }
    None
}

/// The directory of the crate `file` (a path relative to the workspace root)
/// belongs to, its nearest ancestor with a manifest, and that manifest.
fn crate_dir(file: &str, manifest: impl Fn(&str) -> Option<String>) -> Option<(&str, String)>
{
    let mut dir = file;
    while let Some((parent, _)) = dir.rsplit_once('/')
    {
        if let Some(text) = manifest(parent)
        {
            return Some((parent, text));
        }
        dir = parent;
    }
    None
}

// ── One crate's run ───────────────────────────────────────────────────────────

/// The `prlimit` arguments that run `cargo` with `args` under
/// [`MEMORY_LIMIT_GIB`]. A limit given as one value is both the soft and the
/// hard limit, so no process of the run can raise it.
fn limited(args: Vec<String>) -> Vec<String>
{
    let mut limited = vec![
        format!("--as={}", MEMORY_LIMIT_GIB << 30),
        "--".to_owned(),
        "cargo".to_owned(),
    ];
    limited.extend(args);
    limited
}

/// Which of a crate's harnesses a run verifies.
#[derive(Clone, Debug, PartialEq, Eq)]
enum Filter
{
    /// Every harness.
    All,
    /// Those whose path in the crate contains this text, as Kani's
    /// `--harness` filter matches it.
    Harness(String),
    /// Exactly these, by their paths in the crate.
    Exact(Vec<String>),
}

/// The harnesses of `harnessed` a run verifies: the one `harness` names, or
/// the part `shard` takes of the crate's harnesses as Kani lists them, or
/// every one. Fails when the shard takes none.
fn filter(
    root: &Path,
    harnessed: &Harnessed,
    harness: Option<&str>,
    shard: Option<Shard>,
) -> Result<Filter>
{
    if let Some(harness) = harness
    {
        return Ok(Filter::Harness(harness.to_owned()));
    }
    let Some(shard) = shard
    else
    {
        return Ok(Filter::All);
    };
    let names = listed_harnesses(root, &harnessed.package)?;
    let part = shard.of(&names, |path| weight(&harnessed.package, path));
    if part.is_empty()
    {
        bail!(
            "Kani: shard holds no harness, package={} shard={shard} listed={}",
            harnessed.package,
            names.len()
        );
    }
    step(&format!(
        "Kani: verifying a shard, package={} shard={shard} harnesses={} listed={}",
        harnessed.package,
        part.len(),
        names.len()
    ));
    Ok(Filter::Exact(part))
}

/// The `cargo` arguments that verify the harnesses `filter` takes of
/// `package`, each under [`HARNESS_TIME_LIMIT_SECS`], which Kani takes as an
/// unstable option. Kani's unwinding assertions stay on: no
/// `--default-unwind` and no `--no-unwinding-checks`, so a loop a harness's
/// bound does not cover fails it.
fn kani_args(package: &str, filter: &Filter) -> Vec<String>
{
    let mut args: Vec<String> = [
        "kani",
        "-Z",
        "unstable-options",
        "--harness-timeout",
        &format!("{HARNESS_TIME_LIMIT_SECS}s"),
        "--tests",
        "-p",
        package,
    ]
    .map(str::to_owned)
    .to_vec();
    match filter
    {
        Filter::All =>
        {}
        Filter::Harness(harness) => args.extend(["--harness".to_owned(), harness.clone()]),
        Filter::Exact(names) =>
        {
            args.push("--exact".to_owned());
            for name in names
            {
                args.extend(["--harness".to_owned(), name.clone()]);
            }
        }
    }
    args
}

/// The environment every `cargo kani` of a run is given, whatever the
/// caller's. `CARGO_INCREMENTAL=0`: rustc's MIR inliner runs only in a
/// build that is not incremental, and the inlining shapes the program CBMC
/// checks (a loop inlined into each caller is unwound once per call site), so
/// a development host's incremental build, Cargo's default, made a program
/// several times smaller than CI's, whose cache action turns incremental
/// builds off. Both now build the program the job builds, so a harness sized
/// on the development host is sized on CI's program (docs/testing.md
/// § Bounded verification). `RUSTC_WRAPPER` and `RUSTC_WORKSPACE_WRAPPER`
/// empty: Cargo then runs no compiler wrapper, whatever the caller's
/// environment or Cargo configuration names, so no compiler cache server is
/// started that would outlive the run holding its host record
/// (`crate::host_lock::admit_kani`); Kani runs its compiler as `RUSTC`.
const KANI_ENV: [(&str, &str); 3] = [
    ("CARGO_INCREMENTAL", "0"),
    ("RUSTC_WRAPPER", ""),
    ("RUSTC_WORKSPACE_WRAPPER", ""),
];

/// The command that verifies the harnesses `filter` takes of `package`:
/// `cargo kani` under [`MEMORY_LIMIT_GIB`], in [`KANI_ENV`], from `root`.
fn kani_command(root: &Path, package: &str, filter: &Filter) -> Command
{
    let mut command = Command::new("prlimit");
    command
        .args(limited(kani_args(package, filter)))
        .envs(KANI_ENV)
        .current_dir(root);
    command
}

/// Run Kani over one crate under [`MEMORY_LIMIT_GIB`], printing its output as
/// it comes, give `settled` each harness's outcome as soon as no later line
/// can change it, add each harness's outcome to `outcomes`, and fail on what
/// [`Judge`] finds.
fn verify(
    root: &Path,
    harnessed: &Harnessed,
    filter: &Filter,
    outcomes: &mut Vec<(String, Outcome)>,
    settled: &mut dyn FnMut(&Outcome),
) -> Result<()>
{
    step(&format!("Kani: {}", harnessed.package));
    let mut child = kani_command(root, &harnessed.package, filter)
        .stdout(Stdio::piped())
        .spawn()
        .context("failed to launch prlimit (util-linux), which runs cargo kani")?;
    let mut judge = Judge::default();
    let mut given = 0;
    if let Some(stdout) = child.stdout.take()
    {
        for line in BufReader::new(stdout).split(b'\n')
        {
            let line = line.context("failed to read cargo kani's output")?;
            let line = String::from_utf8_lossy(&line);
            println!("{line}");
            judge.line(&line);
            for outcome in judge.finalized().get(given..).unwrap_or_default()
            {
                settled(outcome);
            }
            given = judge.finalized().len();
        }
    }
    let status = child.wait().context("failed to wait for cargo kani")?;
    let (crate_outcomes, mut findings) = judge.finish();
    outcomes.extend(
        crate_outcomes
            .into_iter()
            .map(|o| (harnessed.package.clone(), o)),
    );
    if !status.success()
    {
        findings.push(format!("cargo kani exited with {status}"));
    }
    if !findings.is_empty()
    {
        bail!(
            "Kani: {} failed:\n  {}",
            harnessed.package,
            findings.join("\n  ")
        );
    }
    Ok(())
}

/// How one harness ended.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Verdict
{
    /// Its verdict is `SUCCESSFUL` and no check of it failed or is
    /// undetermined.
    Passed,
    /// Its verdict, or a check of it, says it failed.
    Failed,
    /// Its CBMC ran out of memory under [`MEMORY_LIMIT_GIB`]: a failure,
    /// whatever verdict Kani gives.
    OutOfMemory,
    /// Its CBMC ran past [`HARNESS_TIME_LIMIT_SECS`] and Kani stopped it.
    OverBudget,
    /// Kani started it and printed no verdict for it.
    Unfinished,
}

impl Verdict
{
    /// Its name in the table that closes a run.
    fn label(self) -> &'static str
    {
        match self
        {
            Self::Passed => "PASSED",
            Self::Failed => "FAILED",
            Self::OutOfMemory => "FAILED (out of memory)",
            Self::OverBudget => "FAILED (over budget)",
            Self::Unfinished => "FAILED (no verdict)",
        }
    }
}

/// What became of one harness.
#[derive(Clone, Debug, PartialEq)]
struct Outcome
{
    /// Its path in its crate, as Kani names it.
    harness: String,
    verdict: Verdict,
    /// Why it failed, when it did and Kani's output says why.
    detail: Option<String>,
    /// Kani's `Verification Time` for it, in seconds, when it printed one, or
    /// the time limit when Kani stopped it there.
    seconds: Option<f64>,
}

/// The [`SLOWEST`] outcomes of `outcomes` with a time, slowest first, the
/// earlier first among equal times.
fn slowest(outcomes: &[(String, Outcome)]) -> Vec<(String, Outcome)>
{
    let mut timed: Vec<&(String, Outcome)> = outcomes
        .iter()
        .filter(|(_, o)| o.seconds.is_some())
        .collect();
    timed.sort_by(|(_, a), (_, b)| {
        b.seconds
            .unwrap_or(0.0)
            .total_cmp(&a.seconds.unwrap_or(0.0))
    });
    timed.into_iter().take(SLOWEST).cloned().collect()
}

/// The table that closes a run: each harness, by its package and its path,
/// with its verdict and verification time, in the order Kani ran them.
fn outcome_table(outcomes: &[(String, Outcome)]) -> String
{
    if outcomes.is_empty()
    {
        return "no harness reported a verdict\n".to_owned();
    }
    let mut table = String::new();
    for (package, outcome) in outcomes
    {
        let time = outcome
            .seconds
            .map_or_else(|| "-".to_owned(), |s| format!("{s:.1}s"));
        let _ = writeln!(
            table,
            "{:<22} {time:>9}  {package}: {}",
            outcome.verdict.label(),
            outcome.harness
        );
    }
    table
}

/// The report that closes a run of `outcomes`: every harness, the slowest,
/// each crate's time (each shard's, for a run of `shard`), and the harnesses
/// whose time calls for a change to [`WEIGHTS`].
fn print_closing(outcomes: &[(String, Outcome)], shard: Option<Shard>)
{
    step("Kani: every harness");
    print!("{}", outcome_table(outcomes));
    step(&format!("Kani: the {SLOWEST} slowest harnesses"));
    print!("{}", outcome_table(&slowest(outcomes)));
    step("Kani: time per crate");
    print!("{}", crate_times(outcomes, shard));
    let flags = weight_flags(outcomes, SHARDS, WEIGHTS);
    if !flags.is_empty()
    {
        step("Kani: harnesses whose time calls for a change to WEIGHTS");
        print!("{flags}");
    }
}

/// The weight [`WEIGHTS`] gives the harness at `path` in `package`.
fn weight(package: &str, path: &str) -> u32
{
    weight_in(WEIGHTS, package, path)
}

/// The weight `weights` gives the harness at `path` in `package`, or
/// [`DEFAULT_WEIGHT_SECS`] when it names none.
fn weight_in(weights: &[(&str, &str, u32)], package: &str, path: &str) -> u32
{
    weights
        .iter()
        .find(|(p, h, _)| *p == package && *h == path)
        .map_or(DEFAULT_WEIGHT_SECS, |(_, _, w)| *w)
}

/// The harnesses of `outcomes` in a crate `shards` splits whose measured
/// time calls for a change to `weights`, one line each: one whose time lies
/// past twice its weight or under half of it, by at least
/// [`WEIGHT_SLACK_SECS`], and one with no weight of its own whose time reached
/// [`WEIGHT_THRESHOLD_SECS`]. These name what to update when a shard runs past
/// its 10 minutes.
fn weight_flags(
    outcomes: &[(String, Outcome)],
    shards: &[(&str, usize)],
    weights: &[(&str, &str, u32)],
) -> String
{
    let mut flags = String::new();
    for (package, outcome) in outcomes
    {
        let Some(seconds) = outcome.seconds
        else
        {
            continue;
        };
        if !shards.iter().any(|(split, _)| split == package)
        {
            continue;
        }
        let harness = &outcome.harness;
        match weights
            .iter()
            .find(|(p, h, _)| p == package && h == harness)
        {
            Some((_, _, weight)) =>
            {
                let weight_secs = f64::from(*weight);
                let off = (seconds - weight_secs).abs() >= f64::from(WEIGHT_SLACK_SECS);
                if off && (seconds > 2.0 * weight_secs || seconds < weight_secs / 2.0)
                {
                    let _ = writeln!(
                        flags,
                        "{seconds:>9.1}s  {package}: {harness} (weight {weight}s)"
                    );
                }
            }
            None if seconds >= f64::from(WEIGHT_THRESHOLD_SECS) =>
            {
                let _ = writeln!(
                    flags,
                    "{seconds:>9.1}s  {package}: {harness} (no weight, takes {DEFAULT_WEIGHT_SECS}s)"
                );
            }
            None =>
            {}
        }
    }
    flags
}

/// Each crate's harnesses and the sum of their verification times, in the
/// order the crates ran: the sums that size [`SHARDS`]. A run of one shard
/// labels its crate with the shard (`<package> K/N`), since the sum is that
/// shard's alone; a split crate's sum is the total over its shards' runs.
fn crate_times(outcomes: &[(String, Outcome)], shard: Option<Shard>) -> String
{
    let label = shard.map_or_else(String::new, |shard| format!(" {shard}"));
    let mut crates: Vec<(&str, usize, f64)> = Vec::new();
    for (package, outcome) in outcomes
    {
        let seconds = outcome.seconds.unwrap_or(0.0);
        match crates.iter_mut().find(|(p, _, _)| p == package)
        {
            Some((_, count, sum)) =>
            {
                *count = count.saturating_add(1);
                *sum += seconds;
            }
            None => crates.push((package, 1, seconds)),
        }
    }
    let mut table = String::new();
    for (package, count, sum) in crates
    {
        let _ = writeln!(table, "{sum:>9.1}s  {package}{label}: {count} harness(es)");
    }
    table
}

/// The verdict on one crate's `cargo kani` output, read a line at a time in
/// Kani's default output format: each harness's `Checking harness <name>...`
/// line, a `- Status: <status>` line per check, its `VERIFICATION:- <result>`
/// line and its `Verification Time: <seconds>s` line, then one
/// `Complete - ...` summary. A line that says CBMC ran out of memory marks
/// the harness it falls in, or follows the verdict of, as out of memory; the
/// line `CBMC timed out...` that follows the verdict of a harness Kani stopped
/// at its time limit marks it as over budget.
#[derive(Debug, Default)]
struct Judge
{
    /// The harness whose checks the lines report, until its verdict.
    current: Option<String>,
    /// Checks of the current harness with status `FAILURE`.
    failed: usize,
    /// Checks of the current harness with status `UNDETERMINED`.
    undetermined: usize,
    /// Whether a line since the current harness started says it ran out of
    /// memory.
    out_of_memory: bool,
    /// Harnesses with a `VERIFICATION:-` line.
    judged: usize,
    /// Each harness's outcome, in the order Kani ran them.
    outcomes: Vec<Outcome>,
    /// The summary's counts: harnesses verified, failures, total.
    summary: Option<(usize, usize, usize)>,
    /// How many outcomes, from the first, no later line can change: those
    /// before the start of the next harness or the summary.
    finalized: usize,
    /// Lines that mark a harness out of memory or over budget after the next
    /// harness started, which no outcome takes.
    stray: Vec<String>,
}

impl Judge
{
    /// Read one line of the output.
    fn line(&mut self, line: &str)
    {
        let line = line.trim();
        if let Some(name) = line.strip_prefix("Checking harness ")
        {
            self.unjudged();
            self.finalized = self.outcomes.len();
            self.current = Some(name.trim_end_matches("...").to_owned());
            self.failed = 0;
            self.undetermined = 0;
            self.out_of_memory = false;
        }
        else if let Some(status) = line.strip_prefix("- Status: ")
        {
            match status.trim()
            {
                "FAILURE" => self.failed = self.failed.saturating_add(1),
                "UNDETERMINED" => self.undetermined = self.undetermined.saturating_add(1),
                _ =>
                {}
            }
        }
        else if let Some(result) = line.strip_prefix("VERIFICATION:- ")
        {
            self.verdict(result);
        }
        else if let Some(time) = line.strip_prefix("Verification Time: ")
        {
            if let Some(last) = self.outcomes.last_mut()
                && last.seconds.is_none()
            {
                last.seconds = time.trim_end_matches('s').parse().ok();
            }
        }
        else if line.starts_with("CBMC timed out")
        {
            if let Some(last) = self.open_last()
            {
                last.verdict = Verdict::OverBudget;
                last.seconds = Some(f64::from(HARNESS_TIME_LIMIT_SECS));
            }
            else
            {
                self.stray.push(line.to_owned());
            }
        }
        else if let Some(counts) = line.strip_prefix("Complete - ")
        {
            self.unjudged();
            self.finalized = self.outcomes.len();
            self.summary = summary_counts(counts);
        }
        else if !line.starts_with("- Description: ")
            && line.to_ascii_lowercase().contains("out of memory")
        {
            if self.current.is_some()
            {
                self.out_of_memory = true;
            }
            else if let Some(last) = self.open_last()
            {
                last.verdict = Verdict::OutOfMemory;
            }
            else if !self.outcomes.is_empty()
            {
                self.stray.push(line.to_owned());
            }
        }
    }

    /// The last outcome, when a later line can still change it.
    fn open_last(&mut self) -> Option<&mut Outcome>
    {
        if self.outcomes.len() > self.finalized
        {
            self.outcomes.last_mut()
        }
        else
        {
            None
        }
    }

    /// The outcomes no later line can change, from the first.
    fn finalized(&self) -> &[Outcome]
    {
        self.outcomes.get(..self.finalized).unwrap_or_default()
    }

    /// Judge the current harness on its `VERIFICATION:-` result. A harness
    /// that expects a panic (`#[kani::should_panic]`) passes with failed
    /// checks, which Kani's result then says it encountered as expected.
    fn verdict(&mut self, result: &str)
    {
        let harness = self
            .current
            .take()
            .unwrap_or_else(|| "a harness".to_owned());
        self.judged = self.judged.saturating_add(1);
        let successful = result.starts_with("SUCCESSFUL");
        let expected_panics = successful && result.contains("as expected");
        let detail = if !successful
        {
            Some(format!("verification {result}"))
        }
        else if self.undetermined > 0
        {
            Some(format!("{} undetermined check(s)", self.undetermined))
        }
        else if self.failed > 0 && !expected_panics
        {
            Some(format!("{} failed check(s)", self.failed))
        }
        else
        {
            None
        };
        let verdict = if self.out_of_memory
        {
            Verdict::OutOfMemory
        }
        else if detail.is_some()
        {
            Verdict::Failed
        }
        else
        {
            Verdict::Passed
        };
        self.outcomes.push(Outcome {
            harness,
            verdict,
            detail,
            seconds: None,
        });
    }

    /// Record the current harness, which Kani started, as ending without a
    /// verdict, when there is one.
    fn unjudged(&mut self)
    {
        if let Some(harness) = self.current.take()
        {
            let verdict = if self.out_of_memory
            {
                Verdict::OutOfMemory
            }
            else
            {
                Verdict::Unfinished
            };
            self.outcomes.push(Outcome {
                harness,
                verdict,
                detail: None,
                seconds: None,
            });
        }
    }

    /// Each harness's outcome, and the findings over the whole output, one
    /// line each; no finding when every harness passed. `verify` adds the
    /// finding of an unsuccessful exit.
    fn finish(mut self) -> (Vec<Outcome>, Vec<String>)
    {
        self.unjudged();
        let mut findings: Vec<String> = self
            .outcomes
            .iter()
            .filter_map(|o| {
                let name = &o.harness;
                let detail = o.detail.as_deref();
                match o.verdict
                {
                    Verdict::Passed => None,
                    Verdict::Failed => Some(format!("{name}: {}", detail.unwrap_or("failed"))),
                    Verdict::OutOfMemory => Some(format!(
                        "{name}: FAILED, out of memory under the {MEMORY_LIMIT_GIB} GiB limit{}",
                        detail.map_or_default(|d| format!(" ({d})"))
                    )),
                    Verdict::OverBudget => Some(format!(
                        "{name}: FAILED, over budget at the {HARNESS_TIME_LIMIT_SECS} s time limit"
                    )),
                    Verdict::Unfinished => Some(format!("{name}: no verdict")),
                }
            })
            .collect();
        findings.extend(
            self.stray
                .iter()
                .map(|line| format!("a line no harness takes: {line}")),
        );
        match self.summary
        {
            None => findings.push("no `Complete -` summary: Kani did not finish".to_owned()),
            Some((_, _, 0)) => findings.push("no harness ran".to_owned()),
            Some((verified, failures, total)) =>
            {
                if failures > 0 || verified != total
                {
                    findings.push(format!(
                        "{verified} of {total} harness(es) verified, {failures} failure(s)"
                    ));
                }
                if self.judged != total
                {
                    findings.push(format!(
                        "{} harness result(s) for {total} harness(es)",
                        self.judged
                    ));
                }
            }
        }
        (self.outcomes, findings)
    }
}

/// The counts of the summary `<verified> successfully verified harnesses,
/// <failures> failures, <total> total.`, after its `Complete - ` prefix.
fn summary_counts(counts: &str) -> Option<(usize, usize, usize)>
{
    let mut numbers = counts
        .split(',')
        .map(|part| part.split_whitespace().next()?.parse::<usize>().ok());
    let verified = numbers.next()??;
    let failures = numbers.next()??;
    let total = numbers.next()??;
    Some((verified, failures, total))
}

#[cfg(test)]
mod tests
{
    use std::fmt::Write;

    use super::*;

    // Defect caught: a harness recorded with the bound of the one above it, or
    // of one whose name holds its own.
    #[test]
    fn a_harness_s_unwind_bound_is_the_one_above_its_own_declaration()
    {
        let source = [
            "    #[kani::proof]",
            "    #[kani::unwind(9)]",
            "    // why",
            "    fn walk()",
            "",
            "    #[kani::proof]",
            "    fn walk_all()",
            "    #[kani::unwind(N + 1)]",
            "    fn rest()",
        ]
        .join("\n");
        let other = "#[kani::unwind(3)]\nfn walk()\n";
        let sources = [source, other.to_owned()];
        assert_eq!(unwind_bounds(&sources[..1], "walk"), ["9"]);
        assert_eq!(unwind_bounds(&sources, "walk"), ["9", "3"]);
        assert_eq!(unwind_bounds(&sources, "walk_all"), [""; 0]);
        assert_eq!(unwind_bounds(&sources, "rest"), ["N + 1"]);
        assert_eq!(unwind_bounds(&sources, "absent"), [""; 0]);
    }

    /// A harness's output as Kani 0.68.0 prints it, each check's status given.
    fn harness_output(name: &str, statuses: &[&str], result: &str) -> String
    {
        let mut out = format!("Checking harness {name}...\nRESULTS:\n");
        for (i, status) in statuses.iter().enumerate()
        {
            let _ = write!(
                out,
                "Check {}: x.assertion.{i}\n\t - Status: {status}\n\t - Description: \"d\"\n\n",
                i + 1
            );
        }
        let _ = write!(
            out,
            "SUMMARY:\n ** 0 of {} failed\n\nVERIFICATION:- {result}\nVerification Time: 0.1s\n\n",
            statuses.len()
        );
        out
    }

    /// One artifact of GitHub's list of a repository's artifacts, as the API
    /// gave it for this repository (2026-11-26), with its name, its expiry
    /// (`true` or `false`) and its run's head repository set.
    fn artifact(name: &str, expired: &str, head_repository: u64, run: u64) -> String
    {
        format!(
            r#"{{"id":15104881109,"node_id":"MDg6QXJ0aWZhY3QxNTEwNDg4MTEwOQ==","name":"{name}","size_in_bytes":50399,"url":"https://api.github.com/repos/kottlerg/seraph/actions/artifacts/15104881109","archive_download_url":"https://api.github.com/repos/kottlerg/seraph/actions/artifacts/15104881109/zip","expired":{expired},"digest":"sha256:020a78e673157a682962f293d5903d0b59f6cd62c2fb599f064c0f6d197a1d58","created_at":"2026-11-26T09:50:18Z","updated_at":"2026-11-26T09:50:18Z","expires_at":"2027-02-24T09:37:52Z","workflow_run":{{"id":{run},"repository_id":1160664734,"head_repository_id":{head_repository},"head_branch":"feature/kani-fuzz-ci-time-bound","head_sha":"c2f1384910362dce5b00a627b18afa5c0cb5293e"}}}}"#
        )
    }

    // Defect caught: a pass taken from a fork's run, from an expired
    // artifact, or from an artifact whose name only begins with the key, so
    // a job is skipped on a claim this repository's code never made.
    #[test]
    fn a_stored_pass_is_a_live_artifact_of_exactly_its_name_from_this_repository()
    {
        const OWN: u64 = 1_160_664_734;
        let name = "kani-pass-k";
        let reply = |artifacts: &[String]| {
            json::parse(&format!(
                r#"{{"total_count":{},"artifacts":[{}]}}"#,
                artifacts.len(),
                artifacts.join(",")
            ))
            .unwrap()
        };
        let refused = [
            artifact(name, "false", 4242, 1),
            artifact(name, "true", OWN, 2),
            artifact("kani-pass-kx", "false", OWN, 3),
        ];
        assert_eq!(stored_pass(&reply(&refused), name), None);
        let mut with = refused.to_vec();
        with.push(artifact(name, "false", OWN, 45_793_758_220));
        assert_eq!(
            stored_pass(&reply(&with), name),
            Some(StoredPass {
                run: 45_793_758_220,
                head: "c2f1384910362dce5b00a627b18afa5c0cb5293e".to_owned(),
            })
        );
        assert_eq!(stored_pass(&json::parse("{}").unwrap(), name), None);
    }

    fn pass_key() -> PassKey
    {
        let harnessed = Harnessed {
            package: "elf".to_owned(),
            dir: "shared/elf".to_owned(),
            harnesses: 25,
        };
        PassKey::new(
            &harnessed,
            Shard { index: 1, count: 2 },
            KANI_VERSION,
            &("d".repeat(128), 40),
        )
    }

    // Defect caught: a key that leaves out an input of the verdict, so a
    // pass stored for one Kani release, argument list, memory limit, shard or
    // source stands for another, and a broken proof is skipped.
    #[test]
    fn each_field_of_a_pass_key_changes_the_key()
    {
        let base = pass_key();
        let key = base.key();
        assert_eq!(key.len(), KEY_DIGITS);
        assert_eq!(base.name(), format!("kani-pass-{key}"));
        let mut changed: Vec<PassKey> = Vec::new();
        let mut with = |change: &dyn Fn(&mut PassKey)| {
            let mut other = base.clone();
            change(&mut other);
            changed.push(other);
        };
        with(&|k| k.package = "objsig".to_owned());
        with(&|k| k.shard = Shard { index: 2, count: 2 });
        with(&|k| k.shard = Shard { index: 1, count: 3 });
        with(&|k| k.kani_version = "0.69.0".to_owned());
        with(&|k| {
            for arg in &mut k.args
            {
                if arg.ends_with('s') && arg.starts_with(char::is_numeric)
                {
                    *arg = "601s".to_owned();
                }
            }
        });
        with(&|k| k.args.push("--no-unwinding-checks".to_owned()));
        with(&|k| k.memory_limit_gib = 16);
        with(&|k| k.inputs = "e".repeat(128));
        with(&|k| k.files = 41);
        for other in &changed
        {
            assert_ne!(other, &base);
            assert_ne!(other.key(), key, "{other:?}");
        }
        assert!(base.args.contains(&format!("{HARNESS_TIME_LIMIT_SECS}s")));
        assert_ne!(base.key_of_scheme(PASS_SCHEME + 1), key);
        assert_eq!(pass_key().key(), key);
    }

    // Defect caught: a digest that misses a change to an input file's
    // content, its path or its presence, so a changed source keeps its key.
    #[test]
    fn a_change_to_any_input_file_changes_the_input_digest()
    {
        let dir = std::env::temp_dir().join(format!("xtask-kani-digest-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let files: Vec<String> = [
            "Cargo.lock",
            "rust-toolchain.toml",
            "shared/elf/src/lib.rs",
            "shared/dep/src/lib.rs",
        ]
        .map(str::to_owned)
        .to_vec();
        for file in &files
        {
            let path = dir.join(file);
            std::fs::create_dir_all(path.parent().unwrap()).unwrap();
            std::fs::write(&path, file.as_bytes()).unwrap();
        }
        let whole = |_: &str, _: &str| None;
        let base = input_digest(&dir, &files, &whole).unwrap();
        assert_eq!(base.1, files.len());
        for file in &files
        {
            let path = dir.join(file);
            std::fs::write(&path, b"changed").unwrap();
            assert_ne!(input_digest(&dir, &files, &whole).unwrap(), base, "{file}");
            std::fs::write(&path, file.as_bytes()).unwrap();
        }
        assert_eq!(input_digest(&dir, &files, &whole).unwrap(), base);
        std::fs::remove_file(dir.join(&files[3])).unwrap();
        assert_ne!(input_digest(&dir, &files, &whole).unwrap(), base);
        let mut renamed = files.clone();
        renamed[3] = "shared/dep/src/main.rs".to_owned();
        std::fs::write(dir.join(&renamed[3]), files[3].as_bytes()).unwrap();
        assert_ne!(input_digest(&dir, &renamed, &whole).unwrap(), base);
        // A file's share stands for its content: the digest moves with the
        // share and not with the rest of the file.
        let first_word = |_: &str, text: &str| text.split(' ').next().map(str::to_owned);
        let lock = dir.join(&files[0]);
        let shared = input_digest(&dir, &files, &first_word).unwrap();
        assert_ne!(shared, input_digest(&dir, &files, &whole).unwrap());
        std::fs::write(&lock, b"Cargo.lock rest").unwrap();
        assert_eq!(input_digest(&dir, &files, &first_word).unwrap(), shared);
        std::fs::write(&lock, b"Cargo.lock2 rest").unwrap();
        assert_ne!(input_digest(&dir, &files, &first_word).unwrap(), shared);
        std::fs::remove_dir_all(&dir).unwrap();
    }

    // Defect caught: the key's file set drifting from the selection's, so a
    // change that selects a crate leaves its key, and its stored pass,
    // unchanged, or the key moves with a file the proofs never read.
    #[test]
    fn a_crate_s_key_files_are_the_files_whose_change_selects_it()
    {
        let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("..");
        let workspace = Workspace::load(&root).unwrap();
        let tracked = tracked_files(&root).unwrap();
        let crates = super::harnessed(&root).unwrap();
        for harnessed in &crates
        {
            let files = key_files(&workspace, harnessed, &tracked).unwrap();
            for file in &tracked
            {
                let picked = affected_crates(
                    vec![harnessed.clone()],
                    &workspace,
                    std::slice::from_ref(file),
                    &|_, _| Ok(true),
                )
                .unwrap();
                let selects = picked
                    .iter()
                    .any(|(_, reason)| !matches!(reason, Reason::Job(_)));
                assert_eq!(
                    selects,
                    files.binary_search(file).is_ok(),
                    "{file} for {}",
                    harnessed.package
                );
            }
            for input in [
                "Cargo.lock",
                "rust-toolchain.toml",
                "xtask/src/commands/kani.rs",
            ]
            {
                assert!(files.binary_search(&input.to_owned()).is_ok(), "{input}");
            }
            assert!(
                files
                    .iter()
                    .any(|f| f.starts_with(&format!("{}/", harnessed.dir)))
            );
        }
        // A crate's key holds the sources of a crate it depends on.
        let firmware = crates
            .iter()
            .find(|h| h.package == "devmgr-firmware")
            .unwrap();
        let dependency = workspace
            .dependencies(&firmware.package)
            .unwrap()
            .into_iter()
            .nth(1)
            .unwrap()
            .dir
            .clone();
        let files = key_files(&workspace, firmware, &tracked).unwrap();
        assert!(
            files
                .iter()
                .any(|f| f.starts_with(&format!("{dependency}/")))
        );
    }

    // Defect caught: a pass recorded for a shard whose run judged other
    // harnesses than the shard's (one Kani skipped, one it ran beside them),
    // or for a run with a harness that did not pass, so the stored pass
    // claims a proof no run made.
    #[test]
    fn a_pass_is_recorded_only_for_exactly_the_shard_s_harnesses_all_passed()
    {
        let dir = std::env::temp_dir().join(format!("xtask-kani-record-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let key = pass_key();
        let file = dir.join(format!("{}.txt", key.name()));
        let asked: Vec<String> = ["proofs::a", "proofs::b"].map(str::to_owned).to_vec();
        let outcome = |harness: &str, verdict: Verdict| {
            (
                "elf".to_owned(),
                Outcome {
                    harness: harness.to_owned(),
                    verdict,
                    detail: None,
                    seconds: Some(1.0),
                },
            )
        };
        let short = [outcome("proofs::a", Verdict::Passed)];
        assert!(record_pass(&dir, &key, &asked, &[], &short).is_err());
        let more = [
            outcome("proofs::a", Verdict::Passed),
            outcome("proofs::b", Verdict::Passed),
            outcome("proofs::c", Verdict::Passed),
        ];
        assert!(record_pass(&dir, &key, &asked, &[], &more).is_err());
        let failed = [
            outcome("proofs::a", Verdict::Passed),
            outcome("proofs::b", Verdict::OverBudget),
        ];
        record_pass(&dir, &key, &asked, &[], &failed).unwrap();
        assert!(!file.exists());
        let passed = [
            outcome("proofs::b", Verdict::Passed),
            outcome("proofs::a", Verdict::Passed),
        ];
        record_pass(&dir, &key, &asked, &[], &passed).unwrap();
        let record = std::fs::read_to_string(&file).unwrap();
        assert!(record.starts_with(&format!("name: {}\npackage: elf\nshard: 1/2\n", key.name())));
        std::fs::remove_file(&file).unwrap();
        // A harness a stored part holds is not judged again, and the pass
        // names the run that proved it.
        let reused = [("proofs::b".to_owned(), 77), ("proofs::z".to_owned(), 78)];
        let rest = [outcome("proofs::a", Verdict::Passed)];
        assert!(record_pass(&dir, &key, &asked, &reused, &passed).is_err());
        record_pass(&dir, &key, &asked, &reused, &[]).unwrap_err();
        record_pass(&dir, &key, &asked, &reused, &rest).unwrap();
        let record = std::fs::read_to_string(&file).unwrap();
        assert!(
            record.contains("harnesses: 2\nproved: 1\nreused: 1\n"),
            "{record}"
        );
        assert!(
            record.contains("REUSED  run=77  elf: proofs::b\n"),
            "{record}"
        );
        assert!(!record.contains("proofs::z"), "{record}");
        std::fs::remove_file(&file).unwrap();
        // Every harness reused: the pass is stored with none proved.
        let all = [("proofs::a".to_owned(), 5), ("proofs::b".to_owned(), 6)];
        record_pass(&dir, &key, &asked, &all, &[]).unwrap();
        assert!(file.exists());
        std::fs::remove_dir_all(&dir).unwrap();
    }

    // Defect caught: a part recording a harness whose outcome a later line
    // of Kani's output still changes (an out-of-memory kill or a timeout
    // reported after its verdict), or one that did not pass, so a later job
    // reuses a proof that never completed.
    #[test]
    fn a_part_records_only_passes_no_later_line_can_change()
    {
        let dir = std::env::temp_dir().join(format!("xtask-kani-part-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let key = pass_key();
        let mut part = Part::new(&dir, &key);
        let mut judge = Judge::default();
        let mut given = 0;
        let mut feed = |judge: &mut Judge, line: &str| {
            judge.line(line);
            for outcome in judge.finalized().get(given..).unwrap_or_default()
            {
                part.add(outcome);
            }
            given = judge.finalized().len();
        };
        feed(&mut judge, "Checking harness proofs::a...");
        feed(&mut judge, "VERIFICATION:- SUCCESSFUL");
        assert_eq!(judge.finalized().len(), 0);
        feed(
            &mut judge,
            "CBMC timed out. You may want to rerun your proof with a larger timeout",
        );
        feed(&mut judge, "Checking harness proofs::b...");
        feed(&mut judge, "VERIFICATION:- SUCCESSFUL");
        feed(&mut judge, "Checking harness proofs::c...");
        assert_eq!(judge.finalized().len(), 2);
        // A timeout line after the next harness started changes no outcome
        // already given out; the judge reports it instead.
        feed(
            &mut judge,
            "CBMC timed out. You may want to rerun your proof with a larger timeout",
        );
        assert_eq!(judge.finalized()[1].verdict, Verdict::Passed);
        feed(&mut judge, "VERIFICATION:- FAILED");
        feed(&mut judge, "Checking harness proofs::d...");
        feed(&mut judge, "VERIFICATION:- SUCCESSFUL");
        feed(
            &mut judge,
            "Complete - 2 successfully verified harnesses, 2 failures, 4 total.",
        );
        assert_eq!(judge.finalized().len(), 4);
        let name = key.part_name();
        let text = std::fs::read_to_string(dir.join(format!("{name}.txt"))).unwrap();
        assert_eq!(
            part_harnesses(&text, &name).unwrap(),
            [
                ("proofs::b".to_owned(), None),
                ("proofs::d".to_owned(), None)
            ]
        );
        let mut carried = Part::new(&dir.join("carried"), &key);
        carried.carry("proofs::e", 41);
        let text =
            std::fs::read_to_string(dir.join("carried").join(format!("{name}.txt"))).unwrap();
        assert_eq!(
            part_harnesses(&text, &name).unwrap(),
            [("proofs::e".to_owned(), Some(41))]
        );
        assert!(part_harnesses(&text, &key.name()).is_none());
        let (_, findings) = judge.finish();
        assert!(
            findings.iter().any(|f| f.contains("no harness takes")),
            "{findings:?}"
        );
        std::fs::remove_dir_all(&dir).unwrap();
    }

    /// The sources of a harnessed crate's closure that read a file through
    /// a path they compute (`env!`, `concat!`), which no key can follow,
    /// each with why that read reaches no proof.
    const COMPUTED_READS: &[(&str, &str)] = &[(
        "core/boot/src/signing.rs",
        "its include of the trust store is #[cfg(not(test))], out of the test build Kani verifies",
    )];

    /// Whether an `include!`, `include_str!` or `include_bytes!` call in
    /// `source` takes a path other than a string literal.
    fn reads_a_computed_path(source: &str) -> bool
    {
        ["include!", "include_str!", "include_bytes!"]
            .iter()
            .flat_map(|call| source.match_indices(call).map(|(at, _)| at + call.len()))
            .filter_map(|after| source[after..].trim_start().strip_prefix('('))
            .any(|argument| {
                let argument = argument.trim_start();
                !(argument.starts_with('"')
                    || argument.starts_with("r\"")
                    || argument.starts_with("r#"))
            })
    }

    // Defect caught: a file a proof's build reads that its key does not
    // hold, one a build script reads or one an include reaches by a computed
    // path, so a change to that file keeps the stored pass of a proof it
    // moves.
    #[test]
    fn every_file_a_harnessed_crate_s_build_reads_lies_in_its_key()
    {
        assert!(!reads_a_computed_path(
            "include_str!(\"a\") include!(r\"c\") an `include!`"
        ));
        assert!(reads_a_computed_path("include_bytes!(\n    env!(\"B\"))"));
        let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("..");
        let workspace = Workspace::load(&root).unwrap();
        let tracked = tracked_files(&root).unwrap();
        let crates = super::harnessed(&root).unwrap();
        for harnessed in &crates
        {
            for package in workspace.dependencies(&harnessed.package).unwrap()
            {
                let dir = &package.dir;
                assert!(
                    !tracked.contains(&format!("{dir}/build.rs")),
                    "{dir} has a build script, in {}'s closure",
                    harnessed.package
                );
                let manifest = std::fs::read_to_string(root.join(dir).join("Cargo.toml")).unwrap();
                let names_a_script = manifest.lines().any(|line| {
                    line.split_once('=').is_some_and(|(key, value)| {
                        key.trim() == "build" && value.trim() != "false"
                    })
                });
                assert!(!names_a_script, "{dir}'s manifest names a build script");
                for source in tracked.iter().filter(|f| {
                    affected::under(f, dir)
                        && Path::new(f)
                            .extension()
                            .is_some_and(|e| e.eq_ignore_ascii_case("rs"))
                })
                {
                    let text = std::fs::read_to_string(root.join(source)).unwrap();
                    // A listed source's read is compiled out of the test
                    // build of its own crate only, not of a crate that
                    // depends on it.
                    assert!(
                        !reads_a_computed_path(&text)
                            || (COMPUTED_READS.iter().any(|(s, _)| s == source)
                                && dir == &harnessed.dir),
                        "{source} reads a file by a computed path, in {}'s closure",
                        harnessed.package
                    );
                }
            }
        }
    }

    fn judge(output: &str) -> Vec<String>
    {
        let mut judge = Judge::default();
        for line in output.lines()
        {
            judge.line(line);
        }
        judge.finish().1
    }

    const ONE_PASSED: &str = "Complete - 1 successfully verified harnesses, 0 failures, 1 total.";

    // Defect caught: a run whose harnesses all verified reported as failing,
    // or one with an unreachable check counted against it.
    #[test]
    fn a_run_whose_harnesses_all_verified_passes()
    {
        let out = format!(
            "{}{}Manual Harness Summary:\nComplete - 2 successfully verified harnesses, 0 \
             failures, 2 total.\n",
            harness_output("a::proofs::one", &["SUCCESS", "UNREACHABLE"], "SUCCESSFUL"),
            harness_output("a::proofs::two", &["SUCCESS"], "SUCCESSFUL"),
        );
        assert_eq!(judge(&out), Vec::<String>::new());
    }

    // Defect caught: an undetermined check, which leaves the property
    // unproven, passed because Kani's verdict line reads successful.
    #[test]
    fn an_undetermined_check_fails_the_run_whatever_kanis_verdict()
    {
        let out = format!(
            "{}{ONE_PASSED}\n",
            harness_output("a::proofs::one", &["SUCCESS", "UNDETERMINED"], "SUCCESSFUL")
        );
        let findings = judge(&out);
        assert_eq!(findings, ["a::proofs::one: 1 undetermined check(s)"]);
    }

    // Defect caught: a failed check, an unwinding assertion's among them,
    // passed when Kani's exit status or summary was not read.
    #[test]
    fn a_failed_check_fails_the_run()
    {
        let out = format!(
            "{}Complete - 0 successfully verified harnesses, 1 failures, 1 total.\n",
            harness_output("a::proofs::one", &["SUCCESS", "FAILURE"], "FAILED")
        );
        let findings = judge(&out);
        assert!(findings.contains(&"a::proofs::one: verification FAILED".to_owned()));
        assert!(findings.contains(&"0 of 1 harness(es) verified, 1 failure(s)".to_owned()));
        // A failed check under a verdict that does not say the panic was
        // expected fails even when the verdict reads successful.
        let out = format!(
            "{}{ONE_PASSED}\n",
            harness_output("a::proofs::one", &["FAILURE"], "SUCCESSFUL")
        );
        assert_eq!(judge(&out), ["a::proofs::one: 1 failed check(s)"]);
    }

    // Defect caught: a `should_panic` harness, whose panic checks fail by
    // design, reported as failing.
    #[test]
    fn a_harness_that_panics_as_expected_passes()
    {
        let out = format!(
            "{}{ONE_PASSED}\n",
            harness_output(
                "a::proofs::stops",
                &["FAILURE", "SUCCESS"],
                "SUCCESSFUL (encountered one or more panics as expected)"
            )
        );
        assert_eq!(judge(&out), Vec::<String>::new());
    }

    // Defect caught: a run that verified nothing, or stopped before its
    // summary, reported as passing.
    #[test]
    fn a_run_without_a_summary_or_without_harnesses_fails()
    {
        let out = harness_output("a::proofs::one", &["SUCCESS"], "SUCCESSFUL");
        assert_eq!(
            judge(&out),
            ["no `Complete -` summary: Kani did not finish"]
        );
        let out = "Complete - 0 successfully verified harnesses, 0 failures, 0 total.\n";
        assert_eq!(judge(out), ["no harness ran"]);
        // A summary that counts more harnesses than reported a result.
        let out = format!(
            "{}Complete - 2 successfully verified harnesses, 0 failures, 2 total.\n",
            harness_output("a::proofs::one", &["SUCCESS"], "SUCCESSFUL")
        );
        assert_eq!(judge(&out), ["1 harness result(s) for 2 harness(es)"]);
    }

    fn judged(output: &str) -> (Vec<Outcome>, Vec<String>)
    {
        let mut judge = Judge::default();
        for line in output.lines()
        {
            judge.line(line);
        }
        judge.finish()
    }

    const OUT_OF_MEMORY: &str = "a::proofs::big: FAILED, out of memory under the 12 GiB limit \
                                 (verification FAILED)";

    // Defect caught: a harness whose CBMC ran out of memory under the limit
    // reported as a pass, as skipped, or without naming the limit, whether
    // the line saying so comes before Kani's verdict or after it; or the
    // harnesses after it left unverified.
    #[test]
    fn a_harness_out_of_memory_fails_by_name_and_the_run_goes_on()
    {
        let next = harness_output("a::proofs::small", &["SUCCESS"], "SUCCESSFUL");
        let summary = "Complete - 1 successfully verified harnesses, 1 failures, 2 total.\n";
        let before = format!(
            "Checking harness a::proofs::big...\nOut of memory\n\nCBMC failed\n\n\
             VERIFICATION:- FAILED\nVerification Time: 30.5s\n\n{next}{summary}"
        );
        let after = format!(
            "Checking harness a::proofs::big...\n\nCBMC failed\n\nVERIFICATION:- FAILED\nCBMC \
             appears to have run out of memory.\nVerification Time: 30.5s\n\n{next}{summary}"
        );
        for out in [before, after]
        {
            let (outcomes, findings) = judged(&out);
            assert_eq!(
                findings,
                [OUT_OF_MEMORY, "1 of 2 harness(es) verified, 1 failure(s)"]
            );
            let verdicts: Vec<_> = outcomes.iter().map(|o| (o.verdict, o.seconds)).collect();
            assert_eq!(
                verdicts,
                [
                    (Verdict::OutOfMemory, Some(30.5)),
                    (Verdict::Passed, Some(0.1))
                ]
            );
        }
        // A harness out of memory fails whatever verdict Kani gives it.
        let out = format!(
            "Checking harness a::proofs::big...\nOut of memory\nVERIFICATION:- SUCCESSFUL\n{}",
            "Complete - 1 successfully verified harnesses, 0 failures, 1 total.\n"
        );
        assert_eq!(
            judged(&out).1,
            ["a::proofs::big: FAILED, out of memory under the 12 GiB limit"]
        );
        // A check whose description mentions memory marks nothing.
        let out = format!(
            "{}{ONE_PASSED}\n",
            harness_output("a::proofs::one", &["SUCCESS"], "SUCCESSFUL")
                .replace("\"d\"", "\"out of memory\"")
        );
        assert_eq!(judged(&out).1, Vec::<String>::new());
    }

    // Defect caught: a harness that Kani started and that printed no verdict
    // (its process killed, the run cut short) missing from the outcomes, so
    // the closing table hides it.
    #[test]
    fn a_harness_without_a_verdict_fails_by_name()
    {
        let out = format!(
            "{}Checking harness a::proofs::cut...\n",
            harness_output("a::proofs::one", &["SUCCESS"], "SUCCESSFUL")
        );
        let (outcomes, findings) = judged(&out);
        assert_eq!(
            findings,
            [
                "a::proofs::cut: no verdict",
                "no `Complete -` summary: Kani did not finish"
            ]
        );
        assert_eq!(outcomes.len(), 2);
        assert_eq!(outcomes[1].verdict, Verdict::Unfinished);
    }

    // Defect caught: the closing table leaving a harness out, or giving it
    // another's verdict or time.
    #[test]
    fn the_closing_table_gives_every_harness_its_verdict_and_time()
    {
        let out = format!(
            "{}{}Complete - 1 successfully verified harnesses, 1 failures, 2 total.\n",
            harness_output("a::proofs::one", &["SUCCESS"], "SUCCESSFUL"),
            harness_output("a::proofs::two", &["FAILURE"], "FAILED"),
        );
        let (outcomes, _) = judged(&out);
        let rows: Vec<_> = outcomes
            .into_iter()
            .map(|o| ("pkg".to_owned(), o))
            .collect();
        let table = outcome_table(&rows);
        let lines: Vec<_> = table
            .lines()
            .map(str::split_whitespace)
            .map(Iterator::collect::<Vec<_>>)
            .collect();
        assert_eq!(
            lines,
            [
                ["PASSED", "0.1s", "pkg:", "a::proofs::one"],
                ["FAILED", "0.1s", "pkg:", "a::proofs::two"]
            ]
        );
        assert_eq!(outcome_table(&[]), "no harness reported a verdict\n");
    }

    // Defect caught: Kani run without the memory limit or the time limit, or
    // with a memory limit that a process of the run could raise.
    #[test]
    fn cargo_kani_runs_under_the_memory_limit()
    {
        let args = limited(kani_args(
            "pkg",
            &Filter::Harness("a::proofs::one".to_owned()),
        ));
        let limit = format!("{HARNESS_TIME_LIMIT_SECS}s");
        assert_eq!(
            args,
            [
                "--as=12884901888",
                "--",
                "cargo",
                "kani",
                "-Z",
                "unstable-options",
                "--harness-timeout",
                &limit,
                "--tests",
                "-p",
                "pkg",
                "--harness",
                "a::proofs::one"
            ]
        );
    }

    // Defect caught: Kani run in the caller's incremental setting, which
    // decides rustc's MIR inlining, so the development host built a smaller
    // program than CI's and sized a harness CI then ran out of memory on.
    #[test]
    fn cargo_kani_builds_without_incremental_compilation()
    {
        let command = kani_command(Path::new("/"), "pkg", &Filter::All);
        let incremental = command
            .get_envs()
            .find(|(key, _)| *key == "CARGO_INCREMENTAL")
            .and_then(|(_, value)| value);
        assert_eq!(incremental, Some(std::ffi::OsStr::new("0")));
        assert_eq!(command.get_program(), "prlimit");
    }

    // Defect caught: a compiler wrapper the caller's environment or Cargo
    // configuration names (a compiler cache) started a server that inherited
    // the run's host record and held it after the run, refusing every later
    // kani run.
    #[test]
    fn cargo_kani_runs_no_compiler_wrapper()
    {
        let command = kani_command(Path::new("/"), "pkg", &Filter::All);
        for wrapper in ["RUSTC_WRAPPER", "RUSTC_WORKSPACE_WRAPPER"]
        {
            let value = command
                .get_envs()
                .find(|(key, _)| *key == wrapper)
                .and_then(|(_, value)| value);
            assert_eq!(value, Some(std::ffi::OsStr::new("")), "{wrapper}");
        }
    }

    // Defect caught: a run with another Kani release than the pin, or with
    // none, accepted.
    #[test]
    fn only_the_pinned_release_is_accepted()
    {
        let pinned = format!("Kani Rust Verifier {KANI_VERSION} (cargo plugin)\nCBMC 6.11.0\n");
        assert_eq!(version_mismatch(&pinned), None);
        let other = version_mismatch("Kani Rust Verifier 0.1.0 (cargo plugin)\n").unwrap();
        assert!(other.starts_with("Kani 0.1.0 is installed"), "{other}");
        assert!(
            other.contains(&format!("--version {KANI_VERSION}")),
            "{other}"
        );
        assert!(version_mismatch("cargo 1.0\n").is_some());
    }

    // Defect caught: a crate holding a harness left out of the run, which
    // no run then verifies; a harness attributed to an enclosing crate; a
    // crate run once per harness file; or a harness outside any crate
    // accepted.
    #[test]
    fn every_crate_holding_a_harness_is_run_once_by_its_package()
    {
        let manifest = |dir: &str| match dir
        {
            "a/outer" => Some("[package]\nname = \"outer\"\n".to_owned()),
            "a/outer/inner" => Some(
                "# c\n[lib]\nname = \"lib\"\n\n[package]\nname    =   \"inner-pkg\"\n".to_owned(),
            ),
            "b" => Some("[workspace]\nmembers = []\n".to_owned()),
            _ => None,
        };
        let files = [
            ("a/outer/src/x.rs", 2),
            ("a/outer/inner/src/y.rs", 1),
            ("a/outer/src/z.rs", 3),
        ];
        assert_eq!(
            harnessed_crates(&files, manifest),
            Ok(vec![
                Harnessed {
                    package: "outer".to_owned(),
                    dir: "a/outer".to_owned(),
                    harnesses: 5,
                },
                Harnessed {
                    package: "inner-pkg".to_owned(),
                    dir: "a/outer/inner".to_owned(),
                    harnesses: 1,
                },
            ])
        );
        assert_eq!(
            harnessed_crates(
                &[("a/outer/src/x.rs", 1), ("loose.rs", 1), ("b/src/w.rs", 1)],
                manifest
            ),
            Err(vec![
                "loose.rs (in no crate)".to_owned(),
                "b/src/w.rs (crate b names no package)".to_owned(),
            ])
        );
    }

    fn crates() -> Vec<Harnessed>
    {
        [("services/gpt", 2), ("shared/proto", 1)]
            .into_iter()
            .map(|(dir, harnesses)| Harnessed {
                package: dir.rsplit('/').next().unwrap().to_owned(),
                dir: dir.to_owned(),
                harnesses,
            })
            .collect()
    }

    /// The crates `changed` selects, by package, with their reasons: `proto`
    /// depends on `abi`, `gpt` on nothing, and `other` holds no harness.
    fn select(changed: &[&str]) -> Vec<(String, Reason)>
    {
        let package = |name: &str, dir: &str, deps: &[&str]| affected::Package {
            name: name.to_owned(),
            dir: dir.to_owned(),
            deps: deps.iter().map(|d| (*d).to_owned()).collect(),
        };
        let workspace = Workspace::new(
            vec![
                package("gpt", "services/gpt", &[]),
                package("proto", "shared/proto", &["abi/abi"]),
                package("abi", "abi/abi", &[]),
                package("other", "services/other", &["abi/abi"]),
            ],
            &[],
        );
        let changed: Vec<String> = changed.iter().map(|c| (*c).to_owned()).collect();
        affected_crates(crates(), &workspace, &changed, &|_, h| {
            Ok(h.package == "proto")
        })
        .unwrap()
        .into_iter()
        .map(|(h, r)| (h.package, r))
        .collect()
    }

    fn input(file: &str, package: &str) -> Reason
    {
        Reason::Input(Input {
            file: file.to_owned(),
            package: package.to_owned(),
        })
    }

    // Defect caught: a change in a proof crate that does not select it, or
    // that selects another.
    #[test]
    fn a_change_in_a_proof_crate_selects_that_crate_alone()
    {
        assert_eq!(
            select(&["services/gpt/src/lib.rs"]),
            [("gpt".to_owned(), input("services/gpt/src/lib.rs", "gpt"))]
        );
    }

    // Defect caught: a change in a dependency of a proof crate that leaves
    // the crate out, so a moved dependency's proof goes unverified.
    #[test]
    fn a_change_in_a_dependency_of_a_proof_crate_selects_it()
    {
        assert_eq!(
            select(&["abi/abi/src/lib.rs"]),
            [("proto".to_owned(), input("abi/abi/src/lib.rs", "abi"))]
        );
    }

    // Defect caught: a change no proof crate can see (a document, a package
    // nothing proven depends on) selecting crates, which costs the gate the
    // time the selection exists to save.
    #[test]
    fn a_change_in_neither_selects_nothing()
    {
        assert_eq!(
            select(&["docs/testing.md", "services/other/src/main.rs"]),
            []
        );
        assert_eq!(select(&[]), []);
    }

    // Defect caught: a change to an input of every verification (the Kani
    // pin, the arguments and the judge in this command, the workflow that
    // runs it and stores its passes, the toolchain pin, Cargo's
    // configuration) that leaves a crate out, though it can move any
    // harness's verdict.
    #[test]
    fn a_change_to_the_pin_or_an_input_of_every_build_selects_every_crate()
    {
        for file in [
            "xtask/src/commands/kani.rs",
            ".github/workflows/kani.yml",
            "rust-toolchain.toml",
            ".cargo/config.toml",
        ]
        {
            assert_eq!(
                select(&["docs/x.md", file]),
                [
                    ("gpt".to_owned(), Reason::BuildWide(file.to_owned())),
                    ("proto".to_owned(), Reason::BuildWide(file.to_owned())),
                ],
                "{file}"
            );
        }
    }

    /// A lock file of three path packages and one registry package, `a`
    /// reaching `b` and the registry `c`, `d` reaching `c` alone.
    const LOCK: &str = "# This file is automatically @generated by Cargo.
version = 4

[[package]]
name = \"a\"
version = \"0.1.0\"
dependencies = [
 \"b\",
 \"c 1.0.0 (registry+https://example.invalid/index)\",
]

[[package]]
name = \"b\"
version = \"0.1.0\"

[[package]]
name = \"c\"
version = \"1.0.0\"
source = \"registry+https://example.invalid/index\"
checksum = \"00\"

[[package]]
name = \"d\"
version = \"0.1.0\"
dependencies = [
 \"c\",
]
";

    // Defect caught: a lock share that leaves out a package the crate's
    // build resolves, or an entry's checksum or the format version, so a
    // change the build reads moves no key; or one that keeps a package the
    // crate never reaches, so a bump of another crate's dependency selects
    // it; or one taken from a lock it cannot read whole, instead of the
    // whole file.
    #[test]
    fn a_lock_share_holds_exactly_the_entries_the_crate_reaches()
    {
        let a = lock_share(LOCK, "a").unwrap();
        assert!(a.starts_with("# This file is automatically @generated by Cargo.\nversion = 4\n"));
        for name in ["a", "b", "c"]
        {
            assert!(a.contains(&format!("name = \"{name}\"")), "{name}: {a}");
        }
        assert!(a.contains("checksum = \"00\""));
        assert!(!a.contains("name = \"d\""));
        let d = lock_share(LOCK, "d").unwrap();
        assert!(!d.contains("name = \"a\"") && !d.contains("name = \"b\""));
        // A bump of what only `a` reaches leaves `d`'s share alone.
        let bumped = LOCK.replace(
            "name = \"b\"\nversion = \"0.1.0\"",
            "name = \"b\"\nversion = \"0.2.0\"",
        );
        assert_ne!(lock_share(&bumped, "a"), Some(a.clone()));
        assert_eq!(lock_share(&bumped, "d"), Some(d.clone()));
        let checksum = LOCK.replace("\"00\"", "\"01\"");
        assert_ne!(lock_share(&checksum, "d"), Some(d.clone()));
        assert_ne!(
            lock_share(&LOCK.replace("version = 4", "version = 5"), "d"),
            Some(d.clone())
        );
        // Metadata is kept; an unused patch is not.
        let metadata = format!("{LOCK}\n[metadata]\nx = \"y\"\n");
        assert!(lock_share(&metadata, "d").unwrap().contains("x = \"y\""));
        let unused = format!("{LOCK}\n[[patch.unused]]\nname = \"e\"\nversion = \"1.0.0\"\n");
        assert_eq!(lock_share(&unused, "d"), Some(d));
        // What it cannot read gives no share, so the whole file is the
        // input.
        for broken in [
            format!("{LOCK}\n[other]\nx = 1\n"),
            LOCK.replace("checksum = \"00\"", "unknown = \"00\""),
            LOCK.replace(" \"b\",", " \"missing\","),
        ]
        {
            assert!(lock_share(&broken, "a").is_none(), "{broken}");
        }
        let ambiguous = format!(
            "{LOCK}\n[[package]]\nname = \"c\"\nversion = \"2.0.0\"\nsource = \"registry+https://example.invalid/index\"\n"
        );
        assert!(lock_share(&ambiguous, "d").is_none());
        assert!(lock_share(&ambiguous, "a").is_some());
        assert!(lock_share(LOCK, "e").is_none());
        let twice = format!("{LOCK}\n[[package]]\nname = \"a\"\nversion = \"0.2.0\"\n");
        assert!(lock_share(&twice, "a").is_none());
    }

    // Defect caught: a manifest share that keeps the member list, so adding
    // a member moves every key, or drops a line a member's build reads (a
    // workspace dependency, a patch, a profile, the lints, `exclude`), so a
    // change to it moves none; or one taken from a member list it cannot
    // read, instead of the whole file.
    #[test]
    fn a_manifest_share_drops_only_the_member_lists()
    {
        let manifest = "[workspace]\nresolver = \"2\"\nmembers = [\n    \"a\", # first\n    \"b\",\n]\n\
                        default-members = [\"a\"]\nexclude = [\"x\"]\n\n[workspace.dependencies]\n\
                        b = { path = \"b\" }\n\n[profile.release]\nlto = true\n\n[workspace.lints.rust]\n\
                        unsafe_code = \"deny\"\n";
        let share = manifest_share(manifest).unwrap();
        assert_eq!(
            share,
            "[workspace]\nresolver = \"2\"\nexclude = [\"x\"]\n\n[workspace.dependencies]\n\
             b = { path = \"b\" }\n\n[profile.release]\nlto = true\n\n[workspace.lints.rust]\n\
             unsafe_code = \"deny\"\n"
        );
        let added = manifest.replace("    \"b\",\n", "    \"b\",\n    \"c\",\n");
        assert_eq!(manifest_share(&added).as_ref(), Some(&share));
        for line in [
            "resolver = \"2\"",
            "exclude = [\"x\"]",
            "b = { path = \"b\" }",
            "lto = true",
            "unsafe_code = \"deny\"",
        ]
        {
            let changed = manifest.replace(line, &format!("{line}\nchanged = 1"));
            assert_ne!(manifest_share(&changed).as_ref(), Some(&share), "{line}");
        }
        // A member list it cannot read, or none, gives no share.
        assert!(manifest_share(&manifest.replace("    \"b\",\n", "    { b = 1 },\n")).is_none());
        assert!(
            manifest_share(&manifest.replace("members = [\n", "members = [\"a\",\n")).is_none()
        );
        assert!(manifest_share("[package]\nname = \"a\"\n").is_none());
        // A `members` key of another table is kept.
        let other = format!("{manifest}\n[x]\nmembers = [\"z\"]\n");
        assert!(
            manifest_share(&other)
                .unwrap()
                .contains("members = [\"z\"]")
        );
    }

    // Defect caught: a key that takes only its share of a workspace file a
    // source of the crate's closure reads whole, so a change to the file
    // selects the crate as an input of its build while its key, and its
    // stored pass, stay as they were.
    #[test]
    fn a_shared_file_a_source_reads_enters_the_key_whole()
    {
        let package = |name: &str, dir: &str, deps: &[&str]| affected::Package {
            name: name.to_owned(),
            dir: dir.to_owned(),
            deps: deps.iter().map(|d| (*d).to_owned()).collect(),
        };
        let workspace = Workspace::new(
            vec![
                package("gpt", "services/gpt", &[]),
                package("proto", "shared/proto", &["abi/abi"]),
                package("abi", "abi/abi", &[]),
            ],
            &[("abi/abi/src/lib.rs", "Cargo.lock")],
        );
        let [gpt, proto] = crates().try_into().unwrap();
        let gpt_view = key_view(&workspace, &gpt).unwrap();
        let proto_view = key_view(&workspace, &proto).unwrap();
        let lock = LOCK.replace("name = \"a\"", "name = \"gpt\"");
        assert!(gpt_view("Cargo.lock", &lock).is_some());
        assert_eq!(proto_view("Cargo.lock", &lock), None);
        assert_eq!(gpt_view("rust-toolchain.toml", "x"), None);
        let changed = ["Cargo.lock".to_owned()];
        let picked = affected_crates(vec![proto], &workspace, &changed, &|_, _| Ok(false)).unwrap();
        assert!(matches!(picked.as_slice(), [(_, Reason::Input(_))]));
    }

    // Defect caught: a lock share that misses a package Cargo itself
    // resolves for a harnessed crate's build (an edge kind or a target the
    // walk of the lock does not follow), so a change to it moves no key and
    // a stored pass stands for a build that differs. Cargo's resolve, every
    // edge kind on every target, must lie inside the share of the
    // repository's own lock; a miss fails here and never narrows the share.
    #[test]
    fn every_package_cargo_resolves_for_a_harnessed_crate_is_in_its_lock_share()
    {
        let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("..");
        let lock = std::fs::read_to_string(root.join("Cargo.lock")).unwrap();
        let output = Command::new("cargo")
            .args(["metadata", "--format-version", "1", "--locked"])
            .current_dir(&root)
            .output()
            .unwrap();
        assert!(
            output.status.success(),
            "cargo metadata failed: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        let metadata = json::parse(&String::from_utf8_lossy(&output.stdout)).unwrap();
        let crates = super::harnessed(&root).unwrap();
        assert_ne!(crates.len(), 0);
        for harnessed in &crates
        {
            let share = lock_share(&lock, &harnessed.package)
                .unwrap_or_else(|| panic!("{}: the lock gives no share", harnessed.package));
            let locked = share_packages(&share);
            for package in resolved(&metadata, &harnessed.package)
            {
                assert!(
                    locked.contains(&package),
                    "{}: cargo resolves {package:?}, which its lock share lacks",
                    harnessed.package
                );
            }
        }
    }

    /// A package as the lock names it: its name, version and source.
    type Identity = (String, String, Option<String>);

    /// The packages of the lock share `share`.
    fn share_packages(share: &str) -> Vec<Identity>
    {
        share
            .split("[[package]]\n")
            .skip(1)
            .map(|entry| {
                let value = |key: &str| {
                    entry.lines().find_map(|l| {
                        l.strip_prefix(&format!("{key} = "))
                            .and_then(unquoted)
                            .map(str::to_owned)
                    })
                };
                (
                    value("name").unwrap(),
                    value("version").unwrap(),
                    value("source"),
                )
            })
            .collect()
    }

    /// Every package Cargo's resolve graph in `metadata` (`cargo metadata`'s
    /// output) reaches from the workspace package `package`, over every edge
    /// kind on every target, `package` included.
    fn resolved(metadata: &json::Value, package: &str) -> Vec<Identity>
    {
        let field = |value: &json::Value, key: &str| {
            value
                .get(key)
                .and_then(json::Value::as_str)
                .map(str::to_owned)
        };
        let Some(json::Value::Array(packages)) = metadata.get("packages")
        else
        {
            panic!("cargo metadata lists no packages");
        };
        let identity = |id: &str| -> Identity {
            let p = packages
                .iter()
                .find(|p| field(p, "id").as_deref() == Some(id))
                .unwrap();
            (
                field(p, "name").unwrap(),
                field(p, "version").unwrap(),
                field(p, "source"),
            )
        };
        let Some(json::Value::Array(nodes)) = metadata.get("resolve").and_then(|r| r.get("nodes"))
        else
        {
            panic!("cargo metadata gives no resolve graph");
        };
        let start = packages
            .iter()
            .find(|p| field(p, "name").as_deref() == Some(package) && field(p, "source").is_none())
            .and_then(|p| field(p, "id"))
            .unwrap();
        let mut reached = vec![start];
        let mut next = 0;
        while let Some(id) = reached.get(next).cloned()
        {
            next += 1;
            let node = nodes
                .iter()
                .find(|n| field(n, "id").as_deref() == Some(id.as_str()))
                .unwrap();
            if let Some(json::Value::Array(deps)) = node.get("deps")
            {
                for dep in deps.iter().map(|d| field(d, "pkg").unwrap())
                {
                    if !reached.contains(&dep)
                    {
                        reached.push(dep);
                    }
                }
            }
        }
        reached.iter().map(|id| identity(id)).collect()
    }

    // Defect caught: a change to the lock file or the workspace manifest
    // selecting every crate although it moves the share of only some (a
    // dependency of one service bumped), or selecting a crate whose share
    // did not move, or none whose share did. `select` says that only
    // proto's share moved.
    #[test]
    fn a_change_to_a_shared_file_selects_the_crates_whose_share_moved()
    {
        for file in SHARED
        {
            let file = *file;
            assert_eq!(
                select(&["docs/x.md", file]),
                [("proto".to_owned(), Reason::Share(file.to_owned()))],
                "{file}"
            );
            assert_eq!(
                select(&["services/gpt/src/lib.rs", file]),
                [
                    ("gpt".to_owned(), input("services/gpt/src/lib.rs", "gpt")),
                    ("proto".to_owned(), Reason::Share(file.to_owned())),
                ],
                "{file}"
            );
        }
    }

    // Defect caught: the line saying that no crate is affected giving, after
    // a change to `Cargo.lock` or `Cargo.toml` that moves no crate's share,
    // only that no input was touched, so the changed file it weighed goes
    // unnamed; or naming a shared file the change did not touch.
    #[test]
    fn the_none_line_names_each_changed_shared_file_whose_share_did_not_move()
    {
        let line = |changed: &[&str]| {
            none_affected(&changed.iter().map(|f| (*f).to_owned()).collect::<Vec<_>>())
        };
        let plain = line(&["docs/x.md"]);
        assert!(!plain.contains("share"), "{plain}");
        for file in SHARED
        {
            let one = line(&["docs/x.md", file]);
            assert!(one.contains(&format!("share of {file} moved")), "{one}");
            assert!(
                SHARED
                    .iter()
                    .filter(|f| *f != file)
                    .all(|f| !one.contains(f)),
                "{one}"
            );
        }
        let both = line(SHARED);
        assert!(SHARED.iter().all(|f| both.contains(f)), "{both}");
        assert!(both.ends_with("so no harness is verified"), "{both}");
    }

    // Defect caught: a change that decides only whether the jobs run, or
    // which crates they select (a calling workflow, the selection's module),
    // taken as an input of every verification, so an edit of one proves
    // every crate although no harness's verdict can move.
    #[test]
    fn a_change_to_the_workflows_or_the_selection_proves_no_crate_for_it()
    {
        for file in [".github/workflows/burnin.yml", "xtask/src/affected.rs"]
        {
            assert_eq!(select(&["docs/x.md", file]), [], "{file}");
        }
    }

    // Defect caught: an edit of the workflow that calls the jobs proving no
    // crate past the stored passes, so the call's inputs go unexercised on
    // its own run and on master's, and a broken call lands green, also when
    // the change holds an input of every verification beside it; or one that
    // proves more than the crate with the fewest harnesses for it.
    #[test]
    fn a_change_to_the_jobs_runs_them_on_the_crate_with_the_fewest_harnesses()
    {
        for job in KANI_JOB
        {
            let job = *job;
            assert_eq!(
                select(&["docs/x.md", job]),
                [("proto".to_owned(), Reason::Job(job.to_owned()))]
            );
            assert_eq!(
                select(&["services/gpt/src/lib.rs", job]),
                [
                    ("gpt".to_owned(), input("services/gpt/src/lib.rs", "gpt")),
                    ("proto".to_owned(), Reason::Job(job.to_owned())),
                ]
            );
            assert_eq!(
                select(&["shared/proto/src/lib.rs", job]),
                [("proto".to_owned(), Reason::Job(job.to_owned()))]
            );
            assert_eq!(
                select(&["rust-toolchain.toml", job]),
                [
                    (
                        "gpt".to_owned(),
                        Reason::BuildWide("rust-toolchain.toml".to_owned())
                    ),
                    ("proto".to_owned(), Reason::Job(job.to_owned())),
                ]
            );
            assert_eq!(
                select(&["Cargo.lock", job]),
                [("proto".to_owned(), Reason::Job(job.to_owned()))]
            );
        }
    }

    // Defect caught: a harness Kani stopped at the time limit passed, or
    // reported without its name, the limit or its time, so a slow harness
    // goes unnamed.
    #[test]
    fn a_harness_stopped_at_the_time_limit_fails_as_over_budget()
    {
        let out = format!(
            "{}Checking harness a::proofs::slow...
RESULTS:

CBMC failed
VERIFICATION:-              FAILED
CBMC timed out. You may want to rerun your proof with a larger timeout or              use stubbing to reduce the size of the code the verifier reasons about.
             Complete - 1 successfully verified harnesses, 1 failures, 2 total.
",
            harness_output("a::proofs::one", &["SUCCESS"], "SUCCESSFUL"),
        );
        let (outcomes, findings) = judged(&out);
        assert_eq!(outcomes[0].verdict, Verdict::Passed);
        assert_eq!(outcomes[1].verdict, Verdict::OverBudget);
        assert_eq!(
            outcomes[1].seconds,
            Some(f64::from(HARNESS_TIME_LIMIT_SECS))
        );
        assert_eq!(
            findings[0],
            format!(
                "a::proofs::slow: FAILED, over budget at the {HARNESS_TIME_LIMIT_SECS} s time limit"
            )
        );
    }

    // Defect caught: the closing list of the slowest harnesses leaving out a
    // slow one, naming a fast one before it, or listing more than ten.
    #[test]
    fn the_slowest_list_names_the_ten_slowest_slowest_first()
    {
        let outcome = |i: usize, seconds: Option<f64>| {
            (
                "pkg".to_owned(),
                Outcome {
                    harness: format!("h{i}"),
                    verdict: Verdict::Passed,
                    detail: None,
                    seconds,
                },
            )
        };
        let mut outcomes: Vec<_> = (0..12)
            .map(|i| outcome(i, Some(f64::from(u32::try_from(i).unwrap()))))
            .collect();
        outcomes.push(outcome(12, None));
        let names: Vec<String> = slowest(&outcomes)
            .into_iter()
            .map(|(_, o)| o.harness)
            .collect();
        assert_eq!(
            names,
            ["h11", "h10", "h9", "h8", "h7", "h6", "h5", "h4", "h3", "h2"]
        );
    }

    // Defect caught: `--component` running another crate than it names, or
    // accepting a crate that holds no harness.
    #[test]
    fn a_component_selects_its_crate_alone()
    {
        let crates = || {
            vec![
                Harnessed {
                    package: "kernel".to_owned(),
                    dir: "core/kernel".to_owned(),
                    harnesses: 5,
                },
                Harnessed {
                    package: "vfsd-gpt".to_owned(),
                    dir: "services/vfsd/gpt".to_owned(),
                    harnesses: 15,
                },
            ]
        };
        assert_eq!(selected(crates(), None).unwrap(), crates());
        assert_eq!(
            selected(crates(), Some("vfsd-gpt")).unwrap(),
            [crates().remove(1)]
        );
        let refused = selected(crates(), Some("elf")).unwrap_err().to_string();
        assert!(refused.contains("kernel, vfsd-gpt"), "{refused}");
    }

    // Defect caught: a run that turned the unwinding assertions off, so a
    // loop past a harness's bound passes unchecked, or that dropped the
    // harness filter.
    #[test]
    fn a_run_keeps_unwinding_assertions_and_names_its_harness()
    {
        let args = kani_args("kernel", &Filter::Harness("cpu_mask::proofs::x".to_owned()));
        let args: Vec<&str> = args.iter().map(String::as_str).skip(5).collect();
        assert_eq!(
            args,
            [
                "--tests",
                "-p",
                "kernel",
                "--harness",
                "cpu_mask::proofs::x"
            ]
        );
        assert!(
            !kani_args("kernel", &Filter::All)
                .iter()
                .any(|a| a.contains("unwind"))
        );
    }

    fn names(count: usize) -> Vec<String>
    {
        (0..count).map(|i| format!("m::proofs::h{i:02}")).collect()
    }

    // Defect caught: shards that leave a harness out of every part, so no
    // job proves it, or prove one twice; or parts that depend on the order
    // Kani lists the harnesses in, so two jobs of one run split differently.
    #[test]
    fn the_shards_of_a_crate_take_every_harness_exactly_once()
    {
        for len in 0..12
        {
            let all = names(len);
            for count in 1..=len.saturating_add(2)
            {
                let mut taken: Vec<String> = (1..=count)
                    .flat_map(|index| Shard { index, count }.of(&all, |_| DEFAULT_WEIGHT_SECS))
                    .collect();
                taken.sort();
                assert_eq!(taken, all, "{len} harnesses in {count} shards");
            }
        }
        let mut reversed = names(7);
        reversed.reverse();
        reversed.push(reversed[0].clone());
        let shard = Shard { index: 2, count: 3 };
        let even = |_: &str| DEFAULT_WEIGHT_SECS;
        assert_eq!(shard.of(&reversed, even), shard.of(&names(7), even));
        assert_eq!(
            shard.of(&names(7), even),
            ["m::proofs::h01", "m::proofs::h04"]
        );
    }

    // Defect caught: a deal that ignores the weights, so the slow harnesses
    // of a crate land in one shard and its job runs past its 10 minutes while
    // the others idle; or a weighted deal that drops or repeats a harness, or
    // that depends on the order Kani lists them in.
    #[test]
    fn a_weighted_deal_spreads_the_heavy_harnesses_and_takes_each_once()
    {
        // h00, h03 and h06 heavy: a deal by position puts all three in the
        // first of three parts.
        let weight = |path: &str| match path
        {
            "m::proofs::h00" | "m::proofs::h03" | "m::proofs::h06" => 300,
            _ => 10,
        };
        let all = names(9);
        let parts: Vec<Vec<String>> = (1..=3)
            .map(|index| Shard { index, count: 3 }.of(&all, weight))
            .collect();
        for part in &parts
        {
            let heavy = part.iter().filter(|name| weight(name) == 300).count();
            assert_eq!(heavy, 1, "{part:?}");
            let sum: u32 = part.iter().map(|name| weight(name)).sum();
            assert_eq!(sum, 320, "{part:?}");
        }
        assert_eq!(
            parts[0],
            ["m::proofs::h00", "m::proofs::h01", "m::proofs::h05"]
        );
        for len in 0..12
        {
            let all = names(len);
            let varied = |path: &str| {
                u32::from(path.as_bytes().last().copied().unwrap_or(0)).saturating_mul(7) % 50
            };
            for count in 1..=len.saturating_add(2)
            {
                let mut taken: Vec<String> = (1..=count)
                    .flat_map(|index| Shard { index, count }.of(&all, varied))
                    .collect();
                taken.sort();
                assert_eq!(taken, all, "{len} harnesses in {count} shards");
            }
        }
        let mut reversed = names(9);
        reversed.reverse();
        let shard = Shard { index: 2, count: 3 };
        assert_eq!(shard.of(&reversed, weight), shard.of(&names(9), weight));
    }

    // Defect caught: a weight that names a harness the tree no longer has (a
    // rename, a removal), so the table rots and the harness's successor is
    // dealt at the default weight unnoticed; or a weight for a crate that is
    // not split, which no deal reads.
    #[test]
    fn every_weight_names_a_harness_of_a_split_crate()
    {
        let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("..");
        let crates = super::harnessed(&root).unwrap();
        for (package, path, _) in WEIGHTS
        {
            assert!(
                SHARDS.iter().any(|(split, _)| split == package),
                "WEIGHTS entry {package} {path}: the crate is not in SHARDS"
            );
            let harnessed = crates
                .iter()
                .find(|h| h.package == *package)
                .unwrap_or_else(|| {
                    panic!("WEIGHTS entry {package} {path}: no crate holds a harness")
                });
            let segments: Vec<&str> = path.split("::").collect();
            let (name, module) = segments.split_last().unwrap();
            let module: Vec<&str> = module.iter().copied().filter(|s| *s != "proofs").collect();
            let src = root.join(&harnessed.dir).join("src");
            let file = if module.is_empty()
            {
                src.join("lib.rs")
            }
            else
            {
                let flat = src.join(format!("{}.rs", module.join("/")));
                if flat.exists()
                {
                    flat
                }
                else
                {
                    src.join(module.join("/")).join("mod.rs")
                }
            };
            let text = std::fs::read_to_string(&file).unwrap_or_else(|e| {
                panic!("WEIGHTS entry {package} {path}: {}: {e}", file.display())
            });
            let lines: Vec<&str> = text.lines().map(str::trim).collect();
            let is_proof = |i: usize, fn_line: &str| {
                lines[i].starts_with(fn_line)
                    && lines[..i]
                        .iter()
                        .rev()
                        .take_while(|l| l.starts_with("#["))
                        .any(|l| *l == "#[kani::proof]")
            };
            let written = (0..lines.len()).any(|i| is_proof(i, &format!("fn {name}(")));
            // A harness a `macro_rules!` declares (`fn $name()` under
            // `#[kani::proof]`) is named as the first word of a line of the
            // macro's call.
            let by_macro = (0..lines.len()).any(|i| is_proof(i, "fn $"))
                && lines.iter().any(|line| {
                    line.strip_prefix(name).is_some_and(|rest| {
                        !rest.starts_with(|c: char| c.is_alphanumeric() || c == '_')
                    })
                });
            let declared = written || by_macro;
            assert!(
                declared,
                "WEIGHTS entry {package} {path}: no such harness in {}",
                file.display()
            );
        }
    }

    // Defect caught: a harness whose time has moved far from its weight, or a
    // slow one with no weight, left unflagged, so the next shard overrun does
    // not name what to update; or a flag for a crate no deal weighs, or for
    // the runner's usual spread.
    #[test]
    fn a_time_far_from_its_weight_is_flagged()
    {
        let outcome = |harness: &str, seconds: f64| Outcome {
            harness: harness.to_owned(),
            verdict: Verdict::Passed,
            detail: None,
            seconds: Some(seconds),
        };
        let shards = [("split", 3)];
        let weights = [
            ("split", "a::proofs::slow", 200),
            ("split", "a::proofs::small", 40),
        ];
        let flagged = |package: &str, harness: &str, seconds: f64| {
            !weight_flags(
                &[(package.to_owned(), outcome(harness, seconds))],
                &shards,
                &weights,
            )
            .is_empty()
        };
        // The usual spread, either way.
        assert!(!flagged("split", "a::proofs::slow", 270.0));
        assert!(!flagged("split", "a::proofs::slow", 110.0));
        // Past twice, or under half, its weight.
        assert!(flagged("split", "a::proofs::slow", 401.0));
        assert!(flagged("split", "a::proofs::slow", 99.0));
        // Twice a small weight, but within the slack.
        assert!(!flagged("split", "a::proofs::small", 69.0));
        assert!(flagged("split", "a::proofs::small", 85.0));
        // No weight: flagged from the threshold.
        assert!(!flagged("split", "a::proofs::other", 59.0));
        assert!(flagged("split", "a::proofs::other", 60.0));
        // A crate that is not split.
        assert!(!flagged("whole", "a::proofs::other", 500.0));
        let line = weight_flags(
            &[("split".to_owned(), outcome("a::proofs::other", 75.0))],
            &shards,
            &weights,
        );
        assert_eq!(
            line,
            "     75.0s  split: a::proofs::other (no weight, takes 16s)\n"
        );
        assert_eq!(weight_in(&weights, "split", "a::proofs::slow"), 200);
        assert_eq!(
            weight_in(&weights, "split", "a::proofs::other"),
            DEFAULT_WEIGHT_SECS
        );
    }

    // Defect caught: a shard outside its count, or a malformed one, taken
    // as some part, so a job proves a part no plan meant.
    #[test]
    fn a_shard_is_k_of_n_with_k_from_1_to_n()
    {
        assert_eq!(Shard::parse("2/3").unwrap(), Shard { index: 2, count: 3 });
        assert_eq!(Shard::parse("1/1").unwrap().to_string(), "1/1");
        for bad in ["0/3", "4/3", "1/0", "3", "a/b", "1/2/3", ""]
        {
            let refused = Shard::parse(bad).unwrap_err().to_string();
            assert!(refused.contains("K/N"), "{bad}: {refused}");
        }
    }

    // Defect caught: a shard run that verifies the whole crate, or a
    // harness by a partial match of another's path, so two shards prove it.
    #[test]
    fn a_shard_runs_exactly_its_harnesses()
    {
        let filter = Filter::Exact(vec!["a::proofs::x".to_owned(), "b::proofs::y".to_owned()]);
        let args = kani_args("pkg", &filter);
        let args: Vec<&str> = args.iter().map(String::as_str).skip(5).collect();
        assert_eq!(
            args,
            [
                "--tests",
                "-p",
                "pkg",
                "--exact",
                "--harness",
                "a::proofs::x",
                "--harness",
                "b::proofs::y"
            ]
        );
    }

    // Defect caught: a list read short (the contract harnesses, or a file's
    // harnesses after the first), so a shard drops harnesses; or a list of
    // another shape read as empty, so no shard proves anything.
    #[test]
    fn kanis_list_gives_every_standard_and_contract_harness()
    {
        let text = r#"{
            "kani-version": "0.68.0",
            "file-version": "0.1",
            "standard-harnesses": {
                "src/a.rs": ["a::proofs::one", "a::proofs::two"],
                "src/b.rs": ["b::proofs::three"]
            },
            "contract-harnesses": {"src/c.rs": ["c::proofs::four"]},
            "contracts": [],
            "totals": {"standard-harnesses": 3, "contract-harnesses": 1}
        }"#;
        let mut names = listed_names(text).unwrap();
        names.sort();
        assert_eq!(
            names,
            [
                "a::proofs::one",
                "a::proofs::two",
                "b::proofs::three",
                "c::proofs::four"
            ]
        );
        for bad in [
            "[]",
            r#"{"standard-harnesses": {}}"#,
            r#"{"standard-harnesses": {"a": "x"}, "contract-harnesses": {}}"#,
            r#"{"standard-harnesses": {"a": [1]}, "contract-harnesses": {}}"#,
            "not json",
        ]
        {
            assert!(listed_names(bad).is_err(), "{bad}");
        }
    }

    fn harnessed(package: &str, harnesses: usize) -> Harnessed
    {
        Harnessed {
            package: package.to_owned(),
            dir: format!("shared/{package}"),
            harnesses,
        }
    }

    // Defect caught: a split crate run as one job, or as more shards than it
    // has harnesses (an empty shard fails its job); a crate the table does
    // not name left out; or a table entry for a crate that no longer holds a
    // harness kept silently.
    #[test]
    fn the_plan_runs_each_crate_or_each_of_its_shards_once()
    {
        let crates = [
            harnessed("big", 9),
            harnessed("few", 2),
            harnessed("one", 1),
        ];
        let units = plan_units(&crates, &[("big", 3), ("few", 4)]).unwrap();
        let units: Vec<String> = units.iter().map(|(p, s)| format!("{p} {s}")).collect();
        assert_eq!(
            units,
            [
                "big 1/3", "big 2/3", "big 3/3", "few 1/2", "few 2/2", "one 1/1"
            ]
        );
        let refused = plan_units(&crates, &[("gone", 2)]).unwrap_err().to_string();
        assert!(refused.contains("SHARDS entry gone"), "{refused}");
    }

    // Defect caught: a matrix the workflow cannot read, or an empty one
    // reported as owed, so the prove job runs on an empty matrix and fails.
    #[test]
    fn the_plan_writes_the_matrix_and_whether_it_holds_a_job()
    {
        let units = [
            ("a".to_owned(), Shard { index: 1, count: 2 }),
            ("b".to_owned(), Shard { index: 1, count: 1 }),
        ];
        assert_eq!(
            plan_output(&units),
            "matrix={\"include\":[{\"package\":\"a\",\"shard\":\"1/2\"},\
             {\"package\":\"b\",\"shard\":\"1/1\"}]}\nowed=true\n"
        );
        assert_eq!(plan_output(&[]), "matrix={\"include\":[]}\nowed=false\n");
    }

    // Defect caught: the per-crate sums that size the shards counting a
    // crate twice, mixing crates, or dropping a harness without a time; or a
    // shard run's sum reported as its whole crate's.
    #[test]
    fn the_time_per_crate_sums_each_crates_harnesses()
    {
        let outcome = |seconds| Outcome {
            harness: "h".to_owned(),
            verdict: Verdict::Passed,
            detail: None,
            seconds,
        };
        let outcomes = [
            ("a".to_owned(), outcome(Some(1.5))),
            ("b".to_owned(), outcome(Some(2.0))),
            ("a".to_owned(), outcome(None)),
            ("a".to_owned(), outcome(Some(3.0))),
        ];
        assert_eq!(
            crate_times(&outcomes, None),
            "      4.5s  a: 3 harness(es)\n      2.0s  b: 1 harness(es)\n"
        );
        let shard = Some(Shard { index: 2, count: 3 });
        assert_eq!(
            crate_times(&outcomes[..1], shard),
            "      1.5s  a 2/3: 1 harness(es)\n"
        );
    }
}
