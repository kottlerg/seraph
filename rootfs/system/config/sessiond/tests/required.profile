# required: a server started at boot, which dependent requires
#
# sessiond starts it first, though its name sorts after. It is restarted
# once, 2 s after its session ends, so svctest's requires step finds
# dependent's restart waiting for it.
leader = program /system/tests/fixtures/programs/leader
preset = server
start = boot
restart_limit = 1
restart_backoff = 2s
memory_max = 128M
services_share = 8M
view_system = yes
