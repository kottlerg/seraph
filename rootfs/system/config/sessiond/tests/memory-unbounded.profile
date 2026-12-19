# memory-unbounded: refused at load
#
# Its services share has no finite memory_max above it, so the view service
# every session runs in the services node is bounded by nothing below the
# session's own; sessiond refuses it and logs the refusal.
leader = app test.seraph.leader leader
sets = /system/tests/apps/fixtures.set
services_share = 8M
