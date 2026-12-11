Fixed a data race between renewing the service certificate, when a write to the service table commits, and requests reading it on other threads.
