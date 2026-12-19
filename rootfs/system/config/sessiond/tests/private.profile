# private: a session whose processes run from a private image
#
# of their programs; svctest's image-sharing phase writes its leader's and
# its job's text. Its budget is split: the services node at most 8 MiB of
# the session's 128 MiB.
leader = app test.seraph.leader leader
sets = /system/tests/apps/fixtures.set
memory_max = 128M
services_share = 8M
private_image = yes
