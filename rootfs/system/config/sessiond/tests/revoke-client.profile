# revoke-client: a client of revoke-server's endpoint echo
#
# revoke-server admits it through its own clients. svctest opens its session
# through the remote interface.
leader = app test.seraph.leader leader
sets = /system/tests/apps/fixtures.set
uses = revoke-server:echo:0
memory_max = 128M
services_share = 8M
