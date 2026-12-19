# job-leader: a session whose leader relays svctest's procmgr requests
#
# svctest's app phases open it (services/svctest/src/phases/job_leader.rs):
# sessiond starts the fixtures set's hidden entry as its leader, which runs
# program-modes with no argument, binds /runtime/job-leader in its view, and
# makes svctest's requests as its own, so that the children svctest starts
# are processes of a session, launched by its view service. Its view keeps
# its owner's storage in memory, so the session opens before /data/owners is
# mounted. Its tree is marked unsealed, so a process of the fixtures set's
# agents app below the leader creates agents (CREATE_UNSEALED,
# services/svctest/src/phases/app_agents.rs).
leader = app test.seraph.hidden secret
sets = /system/tests/apps/fixtures.set
memory_max = 128M
services_share = 8M
persist = none
unsealed = yes
