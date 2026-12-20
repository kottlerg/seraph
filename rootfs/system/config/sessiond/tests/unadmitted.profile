# unadmitted: a client of app-server's endpoint echo that nothing admits
#
# Neither app-server's clients nor image policy's clients.app-server name it,
# and it is of another owner, so sessiond refuses it at load.
leader = app test.seraph.leader leader
sets = /system/tests/apps/fixtures.set
uses = app-server:echo:0
memory_max = 128M
services_share = 8M
