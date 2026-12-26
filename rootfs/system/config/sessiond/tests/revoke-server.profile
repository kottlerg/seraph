# revoke-server: a server whose restarts revoke its endpoint originals
#
# Started at boot and restarted 10 s after its session ends, so a stop of
# oomd's in oom_policy is not followed by a restart while that phase runs. Its
# limit is above the stops one run can make: each phase that fills memory
# awaits its restart, and oomd may stop it in each. Its leader is the leader
# fixture's app. revoke-client is admitted to its endpoint echo by the
# profile's own clients.
leader = app test.seraph.leader leader
sets = /system/tests/apps/fixtures.set
preset = server
start = boot
restart_limit = 32
restart_backoff = 10s
persist = none
endpoints = echo:0
endpoint_restart = revoke
clients = revoke-client
memory_max = 128M
services_share = 8M
