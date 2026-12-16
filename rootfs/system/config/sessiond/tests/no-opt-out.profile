# no-opt-out: a session whose processes may not declare
#
# themselves undebuggable or core-less: svctest's job of it is refused both.
leader = program /system/tests/fixtures/programs/leader
debug_opt_out = no
memory_max = 128M
services_share = 8M
view_system = yes
