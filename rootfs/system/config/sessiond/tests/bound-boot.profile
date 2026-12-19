# bound-boot: a profile that starts at boot, which image
#
# policy binds to an interface: refused at load.
leader = app test.seraph.leader leader
sets = /system/tests/apps/fixtures.set
start = boot
memory_max = 128M
services_share = 8M
