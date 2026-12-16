# bound-boot: a profile that starts at boot, which image
#
# policy binds to an interface: refused at load.
leader = program /system/tests/fixtures/programs/leader
start = boot
memory_max = 128M
services_share = 8M
view_system = yes
