# operator: the session svctest opens through sessiond.operator
#
# Its leader is the leader fixture, which runs each line svctest writes.
leader = program /system/tests/fixtures/programs/leader
memory_max = 128M
services_share = 8M
view_system = yes
