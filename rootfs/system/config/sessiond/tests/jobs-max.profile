# jobs-max: a session whose jobs node holds 16 MiB
#
# svctest's operator phase runs a job past it in this session's leader: the
# job dies at the max, and the leader and the view service, charged to the
# services node, go on.
leader = program /system/tests/fixtures/programs/leader
memory_max = 24M
services_share = 8M
view_system = yes
