# dependent: a server started at boot once required's has started
#
# It is restarted once, 100 ms after its session ends, and only once
# required's session has started again.
leader = app test.seraph.leader leader
sets = /system/tests/apps/fixtures.set
preset = server
start = boot
requires = required
restart_limit = 1
restart_backoff = 100ms
memory_max = 128M
services_share = 8M
