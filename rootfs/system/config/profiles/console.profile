# console: the local console's session
# (services/sessiond/docs/configuration.md, section Image profiles).
#
# The terminal opens it through sessiond.console, which image policy binds to
# it; its leader is the shell, the entry shell of the image set's app
# seraph.shell.
leader = app seraph.shell shell
sets = /system/config/apps.set
memory_max = 1G
services_share = 16M
