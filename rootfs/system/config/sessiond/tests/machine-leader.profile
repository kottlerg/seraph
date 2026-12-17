# machine-leader: a session led by the machine app
#
# svctest's session_trust phase opens it: its leader is the hidden entry of
# the test statement's machine app, sealed by the machine test root, which
# the session's view service composes from the machine set alone, since the
# profile names no set. Image policy admits the statement, so the session's
# tree is given the machine root, and sessiond creates the leader on it.
leader = app test.seraph.machine leader
memory_max = 128M
services_share = 8M
