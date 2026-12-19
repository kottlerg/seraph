// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// services/viewd/src/volumes.rs

//! The session's volumes (services/viewd/docs/view.md § Volumes): the
//! placer the leader mints (`VOLUME_PLACER`), and the roots placed through
//! it under `/volumes` (`ADD_VOLUME`), which the view holds for the
//! session's life in its table of volumes (`crate::tree::Viewd`).

use ipc::gate::Admitted;
use ipc::viewd_labels::{self as vl, ViewOp};
use ipc::{IpcMessage, viewd_errors};

use crate::tree::Viewd;

/// Answer the `VOLUME_PLACER` the gate admitted: a volume placer, a SEND
/// with GRANT on `request`, the request endpoint, badged
/// `VOLUME_PLACER_BADGE`, so the root an `ADD_VOLUME` on it carries passes.
///
/// # Errors
///
/// `OUT_OF_MEMORY` when the placer cannot be minted.
pub(crate) fn volume_placer(request: u64) -> Result<IpcMessage, u64>
{
    let placer = syscall::cap_derive_badge(
        request,
        syscall::RIGHTS_EP_SEND_GRANT,
        vl::VOLUME_PLACER_BADGE,
    )
    .map_err(|_| viewd_errors::OUT_OF_MEMORY)?;
    Ok(IpcMessage::builder(viewd_errors::SUCCESS)
        .cap(placer)
        .build())
}

/// Answer the `ADD_VOLUME` `admitted` on `viewd`'s view: place its root as
/// `/volumes/<name>`. The root is kept on success and deleted on every
/// refusal.
///
/// # Errors
///
/// As `viewd_labels::ADD_VOLUME` states.
pub(crate) fn add_volume(viewd: &Viewd, admitted: &Admitted<'_, ViewOp>) -> Result<(), u64>
{
    let refuse = |code: u64| {
        crate::delete_caps(admitted.caps());
        code
    };
    let (name, root) = vl::decode_add_volume(admitted).map_err(refuse)?;
    if !objsig::app::ident::is_entry_name(name) || !is_node_root(root)
    {
        return Err(refuse(viewd_errors::INVALID_ARGUMENT));
    }
    viewd.place_volume(name, root)?;
    std::os::seraph::log!(
        "volume {} placed",
        core::str::from_utf8(name).unwrap_or("?")
    );
    Ok(())
}

/// Whether `cap` can be a node cap a namespace server minted: a SEND with
/// GRANT on an endpoint, the rights a forward of a request carrying a cap
/// needs. Which server it reaches is the placer's to answer for.
pub(crate) fn is_node_root(cap: u64) -> bool
{
    syscall::cap_info(cap, syscall::CAP_INFO_TAG_RIGHTS).is_ok_and(|info| {
        info >> 32 == u64::from(syscall::CAP_TAG_ENDPOINT)
            && info & syscall::RIGHTS_EP_SEND_GRANT == syscall::RIGHTS_EP_SEND_GRANT
    })
}
