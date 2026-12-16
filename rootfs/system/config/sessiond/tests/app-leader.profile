# app-leader: a session led by an app
#
# svctest's sessiond phase opens it: sessiond resolves the leader app's
# hidden entry on the session's view service, creates the leader from the
# row of the fixtures set that names the app, and installs its view, which
# holds no /programs.
leader = app test.seraph.leader leader
sets = /system/tests/apps/fixtures.set
memory_max = 128M
services_share = 8M
view_system = yes
