# shared/ns-client

`no_std` namespace walk helpers for any service holding a badged SEND on a vfsd namespace
endpoint.

---

## Behavior

`walk_to_file` resolves a path to a per-file cap, for example before
`procmgr_labels::CREATE_FROM_FILE`; `walk_to_dir` derives an attenuated subtree or cwd cap to
install on a child through `procmgr_labels::CONFIGURE_NAMESPACE`. Both issue `NS_LOOKUP` requests
through `namespace_protocol::client::PathWalk`, each carrying as many whole remaining components as
fit `MAX_LOOKUP_PATH_LEN` and continuing from the returned cap, as std's walk in
`runtime/ruststd/src/sys/fs/seraph.rs` does, and send `requested_rights` for every component, so the
returned cap carries at most those rights. Each request waits at most the caller's `timeout_ms`;
`walk_to_dir_within` is `walk_to_dir` for a caller that bounds the whole walk instead, and asks it
before each request for the time left. Each reply is decoded whole (`PathWalk::take_reply`) before
any of it is used: a reply the protocol does not allow fails the walk, which deletes every cap it
took. A refusal ends the walk with the server's error. When the server's request gate refused the
request, as it would each time, the error is `PermissionDenied` for a cap without `LOOKUP` and
`NotSupported` for any other reason; it is never `IoError`, the error of a call that failed or was
not answered in time. The sentinel `0xFFFF` requests "everything the caller is allowed", so each
component carries the rights the server composes from the parent cap and the entry
([shared/namespace-protocol/README.md](../namespace-protocol/README.md) § NS_LOOKUP).

---

## Source Layout

```
shared/ns-client/
├── Cargo.toml
├── README.md
└── src/
    └── lib.rs                  # WalkedFile, walk_to_file, walk_to_dir,
                                # walk_to_dir_within
```

---

## Relevant Design Documents

| Document | Content |
|---|---|
| [docs/namespace-model.md](../../docs/namespace-model.md) | Node caps, rights narrowing, walking |
| [shared/namespace-protocol/README.md](../namespace-protocol/README.md) | `NS_LOOKUP` wire format and rights composition |

---

## Summarized By

None
