# machine-unadmitted: a session led by the machine app from an image set
#
# svctest's session_trust phase opens it while the test statement is
# refused: the profile's set, the machine set signed as an image set, lists
# the machine app, so the view service resolves it, and procmgr refuses the
# leader's create, since the session's tree is given no machine root.
leader = app test.seraph.machine leader
sets = /data/machine/apps.set
memory_max = 128M
services_share = 8M
