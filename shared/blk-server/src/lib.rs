// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// shared/blk-server/src/lib.rs

//! The server side of the block contract (`ipc::blk_labels`): the decisions
//! every block server makes on its clients' requests, whether it drives a
//! device or serves a volume from other block capabilities.
//!
//! A server keeps its grants and regions in a [`Grants`], which says what each badge reaches, and
//! its [`Geometry`], in whose blocks every address on the wire counts. It maps a region where its
//! transfers need it, a device's driver for the device (devmgr is then its *mapper*) and a stacked
//! service into its own address space, on a thread that takes its work from a [`JobQueue`]; it
//! learns that a client died from the posts its [`SweepQueues`] hold; and it answers a request with
//! the code of its [`Outcome`].

#![no_std]

extern crate alloc;
#[cfg(test)]
extern crate std;

mod geometry;
mod grants;
mod jobs;
mod outcome;
mod regions;
mod sweep;
mod transfer;

pub use geometry::{Geometry, MAX_BLOCK_SIZE, Volume};
pub use grants::{
    Delivery, Grants, MAX_GRANTS, PartitionAccess, PartitionBound, PartitionTable, RegionRefusal,
    Scope,
};
pub use jobs::{JobQueue, Work};
pub use outcome::Outcome;
pub use regions::{
    MAX_REGIONS_PER_PARTITION, MAX_UNSETTLED_REGIONS, MapRefusal, Mapping, Post, Region,
    RegionAccess, RegionId, RegionTable, Report, Withdrawal,
};
pub use sweep::{FIRST_SWEEP_QUEUE, MAX_SWEEP_QUEUES, Placement, SweepQueues};
pub use transfer::{Disk, PartitionRequest, Run, Standing, Transfer, disk_cap};
