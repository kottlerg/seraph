# memory-unbounded: refused at load
#
# Its services share has no finite memory_max above it, so the view service
# every session runs in the services node is bounded by nothing below the
# session's own; sessiond refuses it and logs the refusal.
leader = program /system/tests/fixtures/programs/leader
services_share = 8M
view_system = yes
