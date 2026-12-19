# restart-unbounded: a server with a restart limit and no
#
# backoff: refused at load.
leader = app test.seraph.leader leader
sets = /system/tests/apps/fixtures.set
preset = server
start = boot
restart_limit = 1
memory_max = 128M
services_share = 8M
