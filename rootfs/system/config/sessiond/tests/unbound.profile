# unbound: a profile image policy binds to no interface,
#
# so svctest's open of it is refused.
leader = app test.seraph.leader leader
sets = /system/tests/apps/fixtures.set
memory_max = 128M
services_share = 8M
