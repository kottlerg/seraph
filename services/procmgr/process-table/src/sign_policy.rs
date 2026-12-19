// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// services/procmgr/process-table/src/sign_policy.rs

//! The signature policy procmgr keeps on each creator's record
//! (docs/signing.md § Signature Policy in procmgr): the set of roles the
//! creator's creates may load. A create's object is verified with the
//! creator's set as the roles it accepts, so a create of an object whose
//! set holds none of them is refused; a child takes its creator's set,
//! narrowed by its own verified set ([`child_roles`]), so no child holds
//! more than its creator.

use ipc::IpcMessage;
use objsig::{Role, RoleSet};

/// The name a create request `req` expects its object to be signed under:
/// its name block (`ipc::procmgr_labels::create_name`), when that is an
/// install path in the canonical form xtask signs under
/// (`objsig::name_is_install_path`). `None`, which procmgr refuses
/// `INVALID_ARGUMENT` before it reads any object, when the block is missing
/// or malformed or the name is not a canonical install path: the slot names
/// `kernel`, `init` and `trust-request` name objects the bootloader alone
/// loads.
#[must_use]
pub fn requested_name(req: &IpcMessage) -> Option<&[u8]>
{
    ipc::procmgr_labels::create_name(req).filter(|name| objsig::name_is_install_path(name))
}

/// The role a `READ_VERIFIED` request's role word names
/// (`ipc::procmgr_labels::READ_VERIFIED_ROLE_WORD`), a role's number: one
/// of `objsig::RoleSet::READABLE`, the roles of a file a reader takes as
/// trusted input, and driver, an image whose declaration its reader parses
/// before it creates the driver from the same run
/// (docs/driver-binding.md § Driver Declarations). `None` for any other
/// value, so a service, program or app image or a bundle-only object is
/// never handed to a reader. A file read this way is never code to its
/// reader: only a create runs a driver image, verified again.
#[must_use]
pub const fn readable_role(word: u64) -> Option<Role>
{
    match Role::from_number(word)
    {
        Some(role) if RoleSet::READABLE.contains(role) => Some(role),
        _ => None,
    }
}

/// The most bytes a `READ_VERIFIED` file in `role` may hold, its trailer
/// included: `READ_VERIFIED_IMAGE_MAX` for a driver image,
/// `READ_VERIFIED_MAX` for a file of any other role.
#[must_use]
pub const fn read_bound(role: Role) -> u64
{
    if matches!(role, Role::Driver)
    {
        ipc::procmgr_labels::READ_VERIFIED_IMAGE_MAX
    }
    else
    {
        ipc::procmgr_labels::READ_VERIFIED_MAX
    }
}

/// What a checked `READ_VERIFIED` request asks for.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct VerifiedRead<'a>
{
    /// The file's length in bytes, 1 to the role's [`read_bound`].
    pub len: u64,
    /// The role the file must be signed in ([`readable_role`]).
    pub role: Role,
    /// The install path the file must be signed under.
    pub name: &'a [u8],
}

impl VerifiedRead<'_>
{
    /// The roles the copy is verified in: [`Self::role`] alone.
    #[must_use]
    pub const fn roles(&self) -> RoleSet
    {
        RoleSet::of(&[self.role])
    }

    /// Whether a sender whose signature policy is `policy` may make the
    /// read: a file of `objsig::RoleSet::READ_ANY` any sender may; a driver
    /// image only a sender whose policy loads drivers, for which the read is
    /// the first half of a create it may make.
    #[must_use]
    pub const fn admitted_by(&self, policy: RoleSet) -> bool
    {
        RoleSet::READ_ANY.contains(self.role) || policy.contains(self.role)
    }
}

/// The read a `READ_VERIFIED` request `req` asks for, its words decoded by
/// `ipc::procmgr_labels::ReadVerifiedRequest::decode`: its length,
/// `data[0]`, when it is 1 to its role's [`read_bound`];
/// its role word, when it names a [`readable_role`]; and its name block,
/// when that is a canonical install path (`objsig::name_is_install_path`).
/// `None`, which procmgr refuses `INVALID_ARGUMENT` before it opens the
/// file, otherwise: a length past the bound would have procmgr reserve and
/// map a copy the request does not bound.
#[must_use]
pub fn verified_read(req: &IpcMessage) -> Option<VerifiedRead<'_>>
{
    let request = ipc::procmgr_labels::ReadVerifiedRequest::decode(req)?;
    let role = readable_role(request.role)?;
    if request.len > read_bound(role) || !objsig::name_is_install_path(request.name)
    {
        return None;
    }
    Some(VerifiedRead {
        len: request.len,
        role,
        name: request.name,
    })
}

/// The un-badged creator's set (init, and svcmgr's mint source): every role
/// a process runs in, and the app role, in which its holder reads an app's
/// files (`READ_APP_FILE`). `Kernel` and `Init` are loaded by the
/// bootloader alone, `BootModule` is the bootloader's permission alone, and
/// `Data` is never code, so a bundle entry is started in the role it runs
/// in.
pub const LOADABLE: RoleSet = RoleSet::of(&[Role::Service, Role::Driver, Role::Program, Role::App]);

/// The roles an image is signed in: those a create verifies its object in,
/// never the app role, whose object is a seal.
const IMAGES: RoleSet = RoleSet::of(&[Role::Service, Role::Driver, Role::Program]);

/// The roles a create by a creator whose set is `policy` verifies its
/// image in: `policy` without the app role, so an app's seal, signed in that
/// role, is never loaded as an image.
#[must_use]
pub const fn image_roles(policy: RoleSet) -> RoleSet
{
    policy.intersection(IMAGES)
}

/// The set of a child whose verified role set is `roles`, created by a
/// creator whose set is `creator`: a program's creates load programs only,
/// so a child whose set holds `Program` takes `creator` narrowed to
/// `Program`; any other child keeps `creator`. Never wider than
/// `creator`.
#[must_use]
pub const fn child_roles(creator: RoleSet, roles: RoleSet) -> RoleSet
{
    let program = RoleSet::of(&[Role::Program]);
    if roles.meets(program)
    {
        creator.intersection(program)
    }
    else
    {
        creator
    }
}

/// Every role a create on a session creator may load: [`LOADABLE`] without
/// the program role.
const SESSION_LOADABLE: RoleSet = RoleSet::of(&[Role::Service, Role::Driver, Role::App]);

/// The set a create made on a badge of the kind `on` takes, by a creator
/// whose set is `creator`: a create on a session creator (a tree creator's
/// served as its session creator's) loads no program, so no session's leader,
/// view service or configuration reader is a program, and no process of a
/// session tree holds the program role; any other create keeps `creator`.
/// Never wider than `creator`.
#[must_use]
pub const fn create_roles(creator: RoleSet, on: crate::CreateOn) -> RoleSet
{
    match on
    {
        crate::CreateOn::SessionCreator => creator.intersection(SESSION_LOADABLE),
        crate::CreateOn::Other => creator,
    }
}

/// The set of a child created from an app (`CREATE_FROM_APP`), by a creator
/// whose set is `creator`: `creator` narrowed to the app role, so an app's
/// process creates from apps and reads their files, as its launcher does,
/// and loads no image. Never wider than `creator`.
#[must_use]
pub const fn app_child_roles(creator: RoleSet) -> RoleSet
{
    creator.intersection(RoleSet::of(&[Role::App]))
}

#[cfg(test)]
mod tests
{
    use super::*;

    use ipc::procmgr_labels::{
        CREATE_FROM_FILE, CREATE_MEMORY_MAX, CREATE_NAME_MAX, CREATE_PROCESS, with_create_name,
    };

    // Defect guarded: a request name the wire carries but the canonical form
    // refuses, or the reverse, so a creator's well-formed name is refused or
    // a name naming its file another way reaches the verifier.
    #[test]
    fn the_wire_bound_on_a_name_is_the_canonical_forms()
    {
        assert_eq!(CREATE_NAME_MAX, objsig::NAME_MAX);
    }

    fn request(label: u64, name: &[u8]) -> IpcMessage
    {
        let builder = IpcMessage::builder(label).word(0, 4096).word(1, 9);
        with_create_name(builder, label, name).unwrap().build()
    }

    #[test]
    fn an_install_path_is_the_requested_name()
    {
        let label = CREATE_FROM_FILE | CREATE_MEMORY_MAX;
        let msg = request(label, b"/system/services/svcmgr");
        assert_eq!(requested_name(&msg), Some(&b"/system/services/svcmgr"[..]));
        let msg = request(CREATE_PROCESS, b"/system/services/devmgr");
        assert_eq!(requested_name(&msg), Some(&b"/system/services/devmgr"[..]));
    }

    // Defect guarded: a creator passing a name that names the file another
    // way, or none, and procmgr verifying under it; or a slot name or a
    // bundle entry name of the earlier format, under which no process
    // image is signed.
    #[test]
    fn a_name_that_is_not_a_canonical_install_path_or_missing_is_refused()
    {
        for label in [CREATE_FROM_FILE, CREATE_PROCESS]
        {
            for name in [
                &b"/system/services//svcmgr"[..],
                b"services/svcmgr",
                b"/system/services/../svcmgr",
                b"a\0",
                b"init",
                b"kernel",
                b"devmgr",
                b"trust-store",
            ]
            {
                assert_eq!(requested_name(&request(label, name)), None, "{name:?}");
            }
        }
        let bare = IpcMessage::builder(CREATE_FROM_FILE).word(0, 4096).build();
        assert_eq!(requested_name(&bare), None);
    }

    fn data_request(len: u64, name: &[u8]) -> IpcMessage
    {
        role_request(len, ipc::procmgr_labels::READ_VERIFIED_DATA, name)
    }

    fn role_request(len: u64, role: u64, name: &[u8]) -> IpcMessage
    {
        use ipc::procmgr_labels::{
            READ_VERIFIED, READ_VERIFIED_NAME_WORD, READ_VERIFIED_ROLE_WORD,
        };
        let builder = IpcMessage::builder(READ_VERIFIED)
            .word(0, len)
            .word(READ_VERIFIED_ROLE_WORD, role);
        ipc::with_name_block(builder, READ_VERIFIED_NAME_WORD, name, CREATE_NAME_MAX)
            .unwrap()
            .build()
    }

    #[test]
    fn a_read_within_the_bound_under_an_install_path_is_admitted()
    {
        use ipc::procmgr_labels::{READ_VERIFIED_CONFIGURATION, READ_VERIFIED_MAX};
        let name = &b"/system/config/devmgr/platform/qemu-virt.platform"[..];
        for len in [1, 4096, READ_VERIFIED_MAX]
        {
            assert_eq!(
                verified_read(&data_request(len, name)),
                Some(VerifiedRead {
                    len,
                    role: Role::Data,
                    name
                }),
                "{len}"
            );
        }
        let name = &b"/system/config/svcmgr/services/index"[..];
        let request = role_request(64, READ_VERIFIED_CONFIGURATION, name);
        let read = verified_read(&request).unwrap();
        assert_eq!(read.roles(), RoleSet::of(&[Role::Configuration]));
    }

    // Defect guarded: a request past the size bound, or of no bytes, reaching
    // the read, so procmgr reserves and maps a copy no bound limits; a
    // request whose name names the file another way reaching the verifier.
    #[test]
    fn a_read_past_the_bound_empty_or_misnamed_is_refused()
    {
        use ipc::procmgr_labels::{READ_VERIFIED, READ_VERIFIED_MAX};
        let name = &b"/data/x"[..];
        assert_eq!(verified_read(&data_request(0, name)), None);
        assert_eq!(
            verified_read(&data_request(READ_VERIFIED_MAX + 1, name)),
            None
        );
        assert_eq!(verified_read(&data_request(u64::MAX, name)), None);
        for name in [&b"/data//x"[..], b"data/x", b"init", b"kernel"]
        {
            assert_eq!(verified_read(&data_request(64, name)), None, "{name:?}");
        }
        let bare = IpcMessage::builder(READ_VERIFIED).word(0, 64).build();
        assert_eq!(verified_read(&bare), None);
        assert_eq!(verified_read(&IpcMessage::new(READ_VERIFIED)), None);
    }

    // Defect guarded: a verified read accepting a service, program, app or
    // bundle role, so a reader is handed a signed program or an app's seal as
    // input it trusts; a role a later reader names (machine-configuration,
    // owner-trust, boot-configuration) refused; or a role word read in
    // another numbering than the signed one.
    #[test]
    fn a_read_names_a_readable_role_alone()
    {
        use ipc::procmgr_labels::{
            READ_VERIFIED_BOOT_CONFIGURATION, READ_VERIFIED_CONFIGURATION, READ_VERIFIED_DATA,
            READ_VERIFIED_DRIVER, READ_VERIFIED_MACHINE_CONFIGURATION, READ_VERIFIED_OWNER_TRUST,
        };
        for role in Role::ALL
        {
            let readable = matches!(
                role,
                Role::Data
                    | Role::Configuration
                    | Role::Driver
                    | Role::MachineConfiguration
                    | Role::OwnerTrust
                    | Role::BootConfiguration
            );
            assert_eq!(
                readable_role(role as u64),
                readable.then_some(role),
                "{role:?}"
            );
            let request = role_request(64, role as u64, b"/data/x");
            assert_eq!(verified_read(&request).is_some(), readable, "{role:?}");
        }
        // An app's seal is verified at its create, never read.
        assert_eq!(readable_role(Role::App as u64), None);
        assert_eq!(verified_read(&role_request(64, 10, b"/data/x")), None);
        for (word, role) in [
            (READ_VERIFIED_DRIVER, Role::Driver),
            (READ_VERIFIED_DATA, Role::Data),
            (READ_VERIFIED_CONFIGURATION, Role::Configuration),
            (
                READ_VERIFIED_MACHINE_CONFIGURATION,
                Role::MachineConfiguration,
            ),
            (READ_VERIFIED_OWNER_TRUST, Role::OwnerTrust),
            (READ_VERIFIED_BOOT_CONFIGURATION, Role::BootConfiguration),
        ]
        {
            assert_eq!(readable_role(word), Some(role), "{word}");
        }
        for word in [0, 14, 31, u64::MAX]
        {
            assert_eq!(readable_role(word), None, "{word}");
        }
    }

    // Defect guarded: a driver image refused at the data bound, so no
    // driver larger than 64 KiB binds; or a data or configuration read
    // admitted past its own bound, so procmgr maps a copy as large as an
    // image for a file that holds a table.
    #[test]
    fn a_driver_read_takes_the_image_bound_and_the_others_the_data_bound()
    {
        use ipc::procmgr_labels::{
            READ_VERIFIED_DRIVER, READ_VERIFIED_IMAGE_MAX, READ_VERIFIED_MAX,
        };
        let name = &b"/system/services/drivers/virtio-rng"[..];
        for len in [READ_VERIFIED_MAX + 1, READ_VERIFIED_IMAGE_MAX]
        {
            let request = role_request(len, READ_VERIFIED_DRIVER, name);
            let read = verified_read(&request);
            assert_eq!(read.map(|read| read.role), Some(Role::Driver), "{len}");
            assert_eq!(verified_read(&data_request(len, name)), None, "{len}");
        }
        let past = role_request(READ_VERIFIED_IMAGE_MAX + 1, READ_VERIFIED_DRIVER, name);
        assert_eq!(verified_read(&past), None);
        assert_eq!(read_bound(Role::Driver), READ_VERIFIED_IMAGE_MAX);
        for role in [
            Role::Data,
            Role::Configuration,
            Role::MachineConfiguration,
            Role::OwnerTrust,
            Role::BootConfiguration,
        ]
        {
            assert_eq!(read_bound(role), READ_VERIFIED_MAX, "{role:?}");
        }
    }

    // Defect guarded: a process whose policy loads no driver reading a
    // driver image through procmgr, so a program is handed a signed driver's
    // bytes it could never run; or a read of input (data, configuration,
    // machine-configuration, owner-trust, boot-configuration) refused to a
    // sender whose policy holds none of those roles, which every reader is.
    #[test]
    fn a_driver_read_is_admitted_only_to_a_policy_that_loads_drivers()
    {
        use ipc::procmgr_labels::READ_VERIFIED_DRIVER;
        let driver = role_request(64, READ_VERIFIED_DRIVER, b"/system/services/drivers/x");
        let driver = verified_read(&driver).unwrap();
        assert!(driver.admitted_by(LOADABLE));
        assert!(driver.admitted_by(RoleSet::of(&[Role::Driver])));
        let program = RoleSet::of(&[Role::Program]);
        for policy in [program, child_roles(LOADABLE, program), RoleSet::EMPTY]
        {
            assert!(!driver.admitted_by(policy), "{policy:?}");
        }
        let data = data_request(64, b"/data/x");
        assert!(verified_read(&data).unwrap().admitted_by(RoleSet::EMPTY));
        for word in [11, 12, 13]
        {
            let request = role_request(64, word, b"/data/x");
            let input = verified_read(&request).unwrap();
            assert!(input.admitted_by(RoleSet::EMPTY), "{word}");
        }
        let configuration = role_request(
            64,
            ipc::procmgr_labels::READ_VERIFIED_CONFIGURATION,
            b"/system/config/x",
        );
        assert!(verified_read(&configuration).unwrap().admitted_by(program));
    }

    // Defect guarded: a creator's set holding the boot-module role, so a
    // bundle entry starts as a boot module, not in the role it runs in; or
    // one without the app role, so no service reads an app's files.
    #[test]
    fn the_unbadged_set_holds_every_runtime_role_and_the_app_role()
    {
        for role in Role::ALL
        {
            let held = matches!(
                role,
                Role::Service | Role::Driver | Role::Program | Role::App
            );
            assert_eq!(LOADABLE.contains(role), held, "{role:?}");
        }
    }

    // Defect guarded: a create verifying its image in the app role, so a
    // seal, which is signed in it, is loaded as an image; or an image role
    // dropped from a creator's create.
    #[test]
    fn a_create_verifies_its_image_without_the_app_role()
    {
        let images = image_roles(LOADABLE);
        assert!(!images.contains(Role::App));
        for role in [Role::Service, Role::Driver, Role::Program]
        {
            assert!(images.contains(role), "{role:?}");
        }
        let program = RoleSet::of(&[Role::Program]);
        assert_eq!(image_roles(child_roles(LOADABLE, program)), program);
        assert!(!child_roles(LOADABLE, program).contains(Role::App));
    }

    #[test]
    fn a_program_child_creates_programs_only()
    {
        let program = RoleSet::of(&[Role::Program]);
        let roles = child_roles(LOADABLE, program);
        assert_eq!(roles, program);
        // Its own program children keep that set.
        assert_eq!(child_roles(roles, program), roles);
        // A set that holds program beside another role narrows too.
        let both = RoleSet::of(&[Role::Program, Role::BootModule]);
        assert_eq!(child_roles(LOADABLE, both), program);
    }

    #[test]
    fn a_system_child_keeps_its_creators_set()
    {
        for roles in [
            RoleSet::of(&[Role::Service]),
            RoleSet::of(&[Role::Service, Role::BootModule]),
            RoleSet::of(&[Role::Driver, Role::BootModule]),
        ]
        {
            assert_eq!(child_roles(LOADABLE, roles), LOADABLE, "{roles:?}");
        }
    }

    #[test]
    fn no_child_set_is_wider_than_its_creators()
    {
        let creators = [
            RoleSet::EMPTY,
            RoleSet::of(&[Role::Program]),
            RoleSet::of(&[Role::Service, Role::Driver]),
            LOADABLE,
        ];
        for creator in creators
        {
            // Every signed set lies within 0..=RoleSet::ALL, whose highest bit is the
            // highest defined role.
            for bits in 0..=RoleSet::ALL.bits()
            {
                let Some(roles) = RoleSet::from_signed(bits)
                else
                {
                    continue;
                };
                let child = child_roles(creator, roles);
                assert!(child.is_subset(creator), "{creator:?} {roles:?}");
            }
        }
    }

    // Defect guarded: an app's process loading images, or taking a role its
    // launcher does not hold.
    #[test]
    fn an_app_child_takes_the_app_role_alone()
    {
        let app = RoleSet::of(&[Role::App]);
        assert_eq!(app_child_roles(LOADABLE), app);
        assert_eq!(image_roles(app_child_roles(LOADABLE)), RoleSet::of(&[]));
        assert_eq!(
            app_child_roles(RoleSet::of(&[Role::Program])),
            RoleSet::of(&[])
        );
    }

    // Defect caught: a create on a session creator (or a tree creator served
    // as one) loading a program, so a session process holds the program role
    // and starts programs, or a create elsewhere narrowed.
    #[test]
    fn a_session_create_loads_no_program()
    {
        let session = create_roles(LOADABLE, crate::CreateOn::SessionCreator);
        assert!(!session.contains(Role::Program));
        assert_eq!(
            session,
            RoleSet::of(&[Role::Service, Role::Driver, Role::App])
        );
        assert!(!image_roles(session).contains(Role::Program));
        assert_eq!(
            create_roles(
                RoleSet::of(&[Role::Program]),
                crate::CreateOn::SessionCreator
            ),
            RoleSet::of(&[])
        );
        assert_eq!(create_roles(LOADABLE, crate::CreateOn::Other), LOADABLE);
    }
}
