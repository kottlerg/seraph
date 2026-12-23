# jobs-max: a session whose jobs node holds 16 MiB
#
# svctest's operator phase runs a job past it in this session's leader: the
# job dies at the max; the leader, which the jobs node charges too, still
# answers, and the view service, charged to the services node, still serves.
leader = app test.seraph.leader leader
sets = /system/tests/apps/fixtures.set
memory_max = 24M
services_share = 8M
