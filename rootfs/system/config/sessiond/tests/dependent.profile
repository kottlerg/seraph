# dependent: a server started at boot once required's has started
#
# It is restarted once, 100 ms after its session ends, and only once
# required's session has started again.
leader = program /system/tests/fixtures/programs/leader
preset = server
start = boot
requires = required
restart_limit = 1
restart_backoff = 100ms
memory_max = 128M
services_share = 8M
view_system = yes
