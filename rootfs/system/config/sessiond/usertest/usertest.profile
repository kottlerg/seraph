# usertest: the test profile, which only the usertest image carries
# (services/sessiond/docs/configuration.md, section Image profiles;
# docs/testing.md, section Harnesses in sessions).
#
# `cargo xtask mkdisk --usertest` stages it into /system/config/profiles/
# with sessiond's usertest-image recipe. sessiond starts it at boot; its
# leader, the hidden entry usertest of the app test.seraph.usertest, runs
# the programs' testers, the app's other hidden entries, from its plan file,
# the app's usertest.conf. The testers make their fixtures in their jobs'
# /scratch, and the shell's tester a directory under /files, the owner's
# storage. It composes the image set and the programs layer's test set,
# which holds usertest's app and the apps usertest checks /apps and
# /settings list. `seeds` gives the view service, by name, the test seeds
# the image grants grant the testers and the apps usertest launches, and
# `on_exit = shutdown` makes sessiond power the system off when usertest
# exits, after its marker. No restart: one run per boot. `unsealed = yes`
# flags the tree, so an entry that carries runs-unsealed, the shell's, the
# runner's and the runner's tester's, creates its agent from a file no seal
# names, which usertest's agent cases check (docs/signing.md, section Code
# with no signer); every shipped profile leaves it sealed.
leader = app test.seraph.usertest usertest
start = boot
memory_max = 1G
services_share = 16M
sets = /system/config/apps.set /system/tests/apps/programs/usertest.set
seeds = logd.control logd.query pwrmgr.deny
on_exit = shutdown
unsealed = yes
