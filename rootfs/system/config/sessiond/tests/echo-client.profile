# echo-client: a client of echo-server's endpoint echo
#
# svctest opens two of its sessions through the remote interface; each
# leader is given a SEND on echo badged for its session, with right 0.
leader = app test.seraph.leader leader
sets = /system/tests/apps/fixtures.set
uses = echo-server:echo:0
memory_max = 128M
services_share = 8M
