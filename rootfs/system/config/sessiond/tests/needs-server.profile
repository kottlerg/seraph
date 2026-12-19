# needs-server: a session that uses owner storage and requires a server
#
# The server it requires, required, uses owner storage too, so while no mount
# is at /data/owners the server has no started session; svctest's unmount
# phases open this profile then and find it answered with the recovery
# console (services/svctest/src/phases/sessiond.rs).
leader = app test.seraph.leader leader
sets = /system/tests/apps/fixtures.set
requires = required
memory_max = 128M
services_share = 8M
