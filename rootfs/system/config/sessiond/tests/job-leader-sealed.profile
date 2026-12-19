# job-leader-sealed: the job-leader session with its tree left unmarked
#
# svctest's procmgr_app_create phase opens it after the job-leader session
# (services/svctest/src/phases/app_agents.rs): its profile leaves unsealed
# at its default, no, so sessiond does not mark its tree unsealed and
# procmgr refuses a create of an agent from the fixtures set's agents app
# in it, whose entry carries runs-unsealed.
leader = app test.seraph.hidden secret
sets = /system/tests/apps/fixtures.set
memory_max = 128M
services_share = 8M
persist = none
