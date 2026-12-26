# Operator customs

Drop trusted Python tool modules in this directory. Compose bind-mounts it into
the daharness API and Jupyter containers at `/var/lib/daharness/dacustoms`.
Set `DACUSTOMS_DIR=/var/lib/daharness/dacustoms` in the checkout's `.env`.

Custom modules execute with daharness privileges; keep secrets and untrusted
code out of this directory.
