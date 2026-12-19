# no-opt-out: a session whose processes may not declare
#
# themselves undebuggable or core-less: svctest's job of it is refused both.
leader = app test.seraph.leader leader
sets = /system/tests/apps/fixtures.set
debug_opt_out = no
memory_max = 128M
services_share = 8M
