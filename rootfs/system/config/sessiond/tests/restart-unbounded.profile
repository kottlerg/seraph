# restart-unbounded: a server with a restart limit and no
#
# backoff: refused at load.
leader = program /system/tests/fixtures/programs/leader
preset = server
start = boot
restart_limit = 1
