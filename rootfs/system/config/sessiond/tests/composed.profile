# composed: a session of the image set and both of the services layer's
# test sets
#
# svctest's view phase opens it: the composition set exports a command name
# the fixtures set exports, and names an identifier of that set under another
# root pin, which the view service refuses and logs.
leader = program /system/tests/fixtures/programs/leader
sets = /system/config/apps.set /system/tests/apps/fixtures.set /system/tests/apps/composition.set
memory_max = 128M
services_share = 8M
view_system = yes
