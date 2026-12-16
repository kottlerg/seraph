# server: a server started at boot and restarted once,
#
# 100 ms after its session ends; svctest stops it twice.
leader = program /system/tests/fixtures/programs/leader
preset = server
start = boot
restart_limit = 1
restart_backoff = 100ms
memory_max = 128M
services_share = 8M
view_system = yes
