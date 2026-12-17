# machine-excluded: a session led by the machine app, trusting the system scope
#
# svctest's session_trust phase opens it while image policy admits the test
# statement: the profile's `trust` rule excludes the machine scope, so sessiond
# reads none of the statement and the session's tree is given no machine root.
# Its view service refuses the row of the machine app in the profile's set, the
# machine set signed as an image set, and the leader is not resolved.
leader = app test.seraph.machine leader
sets = /data/machine/apps.set
memory_max = 128M
services_share = 8M
trust = system
