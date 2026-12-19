// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// services/fixtures/leader/src/endpoint.rs

//! The leader's side of a server-session endpoint
//! (services/sessiond/README.md § Server endpoints): it serves
//! [`SERVED`] when its granted table holds one, and its `call`, `give` and
//! `probe` commands call an endpoint the table holds a SEND on.
//!
//! The endpoint's protocol, which only this fixture speaks:
//!
//! - [`ECHO`]: the reply's word 0 is the caller's badge.
//! - [`KEEP`]: the message carries one capability, which the server keeps;
//!   the reply's word 0 is its index among those kept.
//! - [`PROBE`]: word 0 is an index among those kept; the reply's word 0 is
//!   1 while the capability kept there names an object, 0 once it is gone.

use std::fmt::Write as _;
use std::sync::Mutex;
use std::thread;

use ipc::IpcMessage;
use ipc::badge::Badge;
use std::os::seraph::current_ipc_buf;

use crate::granted;

/// The name the granted table holds the receive side of a declared endpoint
/// `echo` under, the endpoint the leader serves.
pub const SERVED: &str = ":echo";

/// Reply with the caller's badge.
const ECHO: u64 = 1;
/// Keep the capability the message carries.
const KEEP: u64 = 2;
/// Whether a kept capability still names an object.
const PROBE: u64 = 3;

/// The reply label of a request served.
const OK: u64 = 0;
/// The reply label of a request refused.
const REFUSED: u64 = 1;

/// The capabilities callers gave with [`KEEP`], in order.
static KEPT: Mutex<Vec<u64>> = Mutex::new(Vec::new());

/// Serve [`SERVED`] on a thread of its own when the granted table holds it.
pub fn serve_if_given()
{
    if let Some(endpoint) = granted(SERVED)
    {
        thread::spawn(move || serve(endpoint));
    }
}

/// Receive and answer each request on `endpoint` until a receive fails.
fn serve(endpoint: u64) -> !
{
    let buf = current_ipc_buf();
    loop
    {
        // SAFETY: `current_ipc_buf` is this thread's registered IPC buffer.
        let Ok(request) = (unsafe { ipc::ipc_recv(endpoint, buf) })
        else
        {
            loop
            {
                thread::park();
            }
        };
        let (label, word) = answer(&request);
        let reply = IpcMessage::builder(label).word(0, word).build();
        // SAFETY: as above.
        let _ = unsafe { ipc::ipc_reply(&reply, buf) };
    }
}

/// The reply label and word 0 for `request`.
fn answer(request: &IpcMessage) -> (u64, u64)
{
    let kept = || {
        KEPT.lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    };
    match (request.label, request.caps())
    {
        (ECHO, _) => (OK, request.badge),
        (KEEP, &[cap]) =>
        {
            let index = {
                let mut kept = kept();
                kept.push(cap);
                kept.len().saturating_sub(1)
            };
            (OK, u64::try_from(index).unwrap_or(u64::MAX))
        }
        (PROBE, _) =>
        {
            let cap = usize::try_from(request.word(0))
                .ok()
                .and_then(|index| kept().get(index).copied());
            cap.map_or((REFUSED, 0), |cap| {
                let alive = syscall::cap_info(cap, syscall_abi::CAP_INFO_TAG_RIGHTS).is_ok();
                (OK, u64::from(alive))
            })
        }
        _ => (REFUSED, 0),
    }
}

/// Call the endpoint the granted table holds under `name` with `msg`: its reply's
/// word 0, or the line saying why there is none.
fn call(name: &str, msg: &IpcMessage) -> Result<u64, String>
{
    let Some(endpoint) = granted(name)
    else
    {
        return Err(format!("{name} missing"));
    };
    // SAFETY: `current_ipc_buf` is this thread's registered IPC buffer.
    match unsafe { ipc::ipc_call(endpoint, msg, current_ipc_buf()) }
    {
        Ok(reply) if reply.label == OK => Ok(reply.word(0)),
        Ok(reply) => Err(format!("{name} refused {:#x}", reply.label)),
        Err(e) => Err(format!("{name} failed {e}")),
    }
}

/// `call <name>`: `<name> identity=<hex> rights=<hex> kind=<n>`, the badge
/// the server saw on the leader's SEND.
pub fn call_line(name: &str) -> String
{
    match call(name, &IpcMessage::new(ECHO))
    {
        Ok(word) =>
        {
            let badge = Badge::from_raw(word);
            let mut line = String::new();
            let _ = write!(
                line,
                "{name} identity={:#x} rights={:#x} kind={}",
                badge.identity(),
                badge.rights().raw(),
                badge.kind().code()
            );
            line
        }
        Err(line) => line,
    }
}

/// `give <name>`: give the server a copy of the leader's SEND under
/// `name`; `<name> kept=<index>`.
pub fn give_line(name: &str) -> String
{
    let Some(endpoint) = granted(name)
    else
    {
        return format!("{name} missing");
    };
    let Ok(copy) = syscall::cap_derive(endpoint, syscall::RIGHTS_EP_SEND)
    else
    {
        return format!("{name} not copied");
    };
    let msg = IpcMessage::builder(KEEP).cap(copy).build();
    match call(name, &msg)
    {
        Ok(index) => format!("{name} kept={index}"),
        Err(line) => line,
    }
}

/// `probe <name> <index>`: `<name> kept <index> alive` or `... dead`.
pub fn probe_line(name: &str, index: &str) -> String
{
    let Ok(index) = index.parse::<u64>()
    else
    {
        return format!("{name} bad index {index}");
    };
    let msg = IpcMessage::builder(PROBE).word(0, index).build();
    match call(name, &msg)
    {
        Ok(1) => format!("{name} kept {index} alive"),
        Ok(_) => format!("{name} kept {index} dead"),
        Err(line) => line,
    }
}
