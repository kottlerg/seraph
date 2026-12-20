# administrator-ungranted: a session that administers the machine, whose
# grants name the session's read capability and not the crash-read capability
#
# svctest's sessiond phase opens it: its leader, the fixtures set's leader
# app, launches the reader app as a job, which asks crashd.read and logd.read
# (services/svctest/src/phases/session_crash.rs).
leader = app test.seraph.leader leader
sets = /system/tests/apps/fixtures.set
memory_max = 128M
services_share = 8M
administration = machine
