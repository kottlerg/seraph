# echo-server: a server started at boot that serves the endpoint echo
#
# Its clients' badges may carry rights 0 and 1. Its leader, the leader
# fixture, answers each call on it (services/fixtures/leader/README.md). It
# does not restart, so its endpoint is closed when its session ends.
leader = program /system/tests/fixtures/programs/leader
preset = server
start = boot
endpoints = echo:0+1
memory_max = 128M
services_share = 8M
view_system = yes
