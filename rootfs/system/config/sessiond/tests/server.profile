# server: a server started at boot and restarted once,
#
# 100 ms after its session ends; svctest stops it twice.
leader = app test.seraph.leader leader
sets = /system/tests/apps/fixtures.set
preset = server
start = boot
restart_limit = 1
restart_backoff = 100ms
memory_max = 128M
services_share = 8M
