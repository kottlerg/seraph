# other-hidden: a server whose leader names an entry of another app
#
# The leader is an entry of the server fixture's app test.seraph.server that
# the app does not hold, so sessiond takes the profile and starts it at boot,
# and its view service resolves no such entry, so sessiond sends no create and
# does not start it (services/svctest/src/phases/sessiond.rs).
leader = app test.seraph.server leader
sets = /system/tests/apps/fixtures.set
preset = server
start = boot
memory_max = 128M
services_share = 8M
