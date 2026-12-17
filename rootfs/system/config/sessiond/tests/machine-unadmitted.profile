# machine-unadmitted: a session led by the machine app from an image set
#
# svctest's session_trust phase opens it while the test statement is
# refused: the profile's set, the machine set signed as an image set, lists
# the machine app, but the session's tree is given no machine root, so its
# view service refuses the app's row and the leader is not resolved; procmgr
# would refuse the leader's create in that tree in any case.
leader = app test.seraph.machine leader
sets = /data/machine/apps.set
memory_max = 128M
services_share = 8M
