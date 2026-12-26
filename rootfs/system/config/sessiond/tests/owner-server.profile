# owner-server: a server that keeps its owner's storage
#
# Started at boot and restarted 10 s after its session ends, so a stop of
# oomd's in oom_policy is not followed by a restart while that phase runs. Its
# limit is above the stops one run can make: each phase that fills memory
# awaits its restart, and oomd may stop it in each. It states no persist, so
# it keeps its owner's storage under /data/owners: a restart ended by the loss
# of that mount is held, not charged, until the mount returns
# (services/svctest/src/phases/unmount.rs).
leader = app test.seraph.leader leader
sets = /system/tests/apps/fixtures.set
preset = server
start = boot
restart_limit = 32
restart_backoff = 10s
memory_max = 128M
services_share = 8M
