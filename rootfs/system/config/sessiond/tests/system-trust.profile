# system-trust: a session led by an app, trusting the system scope
#
# svctest's session_trust phase opens it: the leader is the fixtures set's
# leader app, which the build root seals. The profile's `trust` rule names the
# system scope alone, so its view lists the fixtures set's apps and refuses
# the machine app, which its second set, the machine set signed as an image
# set, lists under the machine test root.
leader = app test.seraph.leader leader
sets = /system/tests/apps/fixtures.set /data/machine/apps.set
memory_max = 128M
services_share = 8M
view_system = yes
trust = system
