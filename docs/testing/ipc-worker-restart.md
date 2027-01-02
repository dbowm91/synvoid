# Signed worker handoff and replacement qualification

Each worker launch gets an exclusive temporary directory and its own consumable
copy of the supervisor's IPC session key, not a shared PID-derived path.
The supervisor passes the file path, not the key, in the environment. On Unix
the directory and file are created with modes 0700 and 0600. The existing reader
continues to validate ownership and permissions. A configured missing or invalid
handoff is an error, not permission to attempt unsigned IPC.

The worker record owns the handoff until it is consumed or the launch fails
or exits. The supervisor can retire a read-only sandbox grant after receiving a
signed startup frame where the OS-supplied peer PID, claimed startup PID and
recorded child PID all match. It does not relax the filesystem sandbox or assume
that a peer without OS credentials is the child. Where peer PID evidence is
unavailable, the private per-launch file is retained until the owning record
is stopped, reaped or dropped. Non-Unix filesystem and peer-identity behavior
is not established by the Linux runtime qualification. A hard-killed supervisor
cannot promise destructor cleanup of an unread key; no global temp-directory
deletion is attempted.

The isolated qualification runs strict frame verification against wrong-key and
unsigned controls, overlapping and replacement handoffs, failed-spawn and
dead-child cleanup, and a real foreground supervisor whose owned worker is
killed through a pidfd. A different worker must serve the same exact synthetic
origin bytes and leave no unconsumed key. Both default-off and required
filesystem-sandbox cases must pass without changing their policy. Only
loopback HTTP is used; this is not public transport, mesh, or deployment
qualification.
