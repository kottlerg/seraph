# echo-server: a server started at boot that serves the endpoint echo
#
# Its clients' badges may carry rights 0 and 1. Its leader, the leader
# fixture's app test.seraph.leader, created from the fixtures set, answers each
# call on it (services/fixtures/leader/README.md). It does not restart, so its
# endpoint is closed when its session ends.
leader = app test.seraph.leader leader
sets = /system/tests/apps/fixtures.set
preset = server
start = boot
endpoints = echo:0+1
memory_max = 128M
services_share = 8M
