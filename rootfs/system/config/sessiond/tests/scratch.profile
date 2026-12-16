# scratch: a session that keeps its owner's storage in memory
#
# Its view serves /files and /settings from an in-memory tree that ends with
# the session: svctest's sessiond_operator phase writes /files in one
# session and finds it absent in the next
# (services/svctest/src/phases/session_scratch.rs).
leader = program /system/tests/fixtures/programs/leader
memory_max = 64M
services_share = 8M
persist = none
