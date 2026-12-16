# recovery: the local console's recovery console
# (services/sessiond/docs/configuration.md, section Image profiles).
#
# sessiond opens it in place of the console profile while no mount is at
# /data/owners, as image policy's recovery.console line names it. Its owner's
# storage is kept in its view service's memory and ends with the session
# (persist = none); its leader is the shell.
leader = program /programs/shell
memory_max = 1G
services_share = 16M
persist = none
