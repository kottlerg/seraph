# operator: the session svctest opens through sessiond.operator
#
# Its leader is the leader fixture's app, test.seraph.leader, created from the
# fixtures set and running each line svctest writes.
leader = app test.seraph.leader leader
sets = /system/tests/apps/fixtures.set
memory_max = 128M
services_share = 8M
