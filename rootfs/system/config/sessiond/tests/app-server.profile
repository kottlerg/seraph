# app-server: a server led by the server fixture's app
#
# Its leader, the hidden entry of the test app test.seraph.server created from
# the fixtures set, runs the leader fixture's body and asks files, home and
# temp, of which app-server.grants grants home and temp. keep-client is
# admitted to its endpoint echo by the profile's own clients; its endpoint
# originals are kept over a restart. It restarts once, which svctest's
# operator phase spends, so it does not restart while oom_policy runs.
leader = app test.seraph.server server
sets = /system/tests/apps/fixtures.set
preset = server
start = boot
restart_limit = 1
restart_backoff = 100ms
persist = none
endpoints = echo:0
clients = keep-client
memory_max = 128M
services_share = 8M
