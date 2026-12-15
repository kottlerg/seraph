# required: a session started at boot, which dependent
#
# requires: sessiond starts it first, though its name sorts after.
leader = program /system/tests/fixtures/programs/leader
start = boot
