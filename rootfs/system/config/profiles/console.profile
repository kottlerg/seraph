# console: the local console's session
# (services/sessiond/docs/configuration.md, section Image profiles).
#
# The terminal opens it through sessiond.console, which image policy binds to
# it; its leader is the shell.
leader = program /programs/shell
memory_max = 1G
services_share = 16M
