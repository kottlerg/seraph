# usertest: the test profile, which only the usertest image carries
# (services/sessiond/docs/configuration.md, section Image profiles;
# docs/testing.md, section Harnesses in sessions).
#
# `cargo xtask mkdisk --usertest` stages it into /system/config/profiles/
# with sessiond's usertest-image recipe. sessiond starts it at boot; its
# leader, usertest, runs the programs' testers from its plan file
# (/system/tests/usertest.conf); the testers make their fixture
# directories under /files, the owner's storage. Its view holds a
# read-only /system, where usertest, its testers and the shell tester's
# fixture are. It composes the image set and the programs layer's test set,
# whose apps usertest checks /apps and /settings list. `seeds` gives usertest, by name, the test seeds its testers
# take, and `on_exit = shutdown` makes sessiond power the system off when
# usertest exits, after its marker. No restart: one run per boot.
leader = program /system/tests/usertest
start = boot
memory_max = 1G
services_share = 16M
sets = /system/config/apps.set /system/tests/apps/programs/usertest.set
view_system = yes
seeds = logd.control logd.query pwrmgr.deny
on_exit = shutdown
