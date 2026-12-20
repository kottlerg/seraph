# keep-client: a client of app-server's endpoint echo
#
# app-server admits it through its own clients. svctest opens its session
# through the remote interface; its leader is given a SEND on echo badged for
# its session, with right 0.
leader = app test.seraph.leader leader
sets = /system/tests/apps/fixtures.set
uses = app-server:echo:0
memory_max = 128M
services_share = 8M
