# PersistenceHunter

Lists what starts automatically and flags the suspicious entries. Read-only.

```
pip install -e .
sudo python Tools/PersistenceHunter/persistencehunter.py                 # this host
python Tools/PersistenceHunter/persistencehunter.py --root /mnt/image    # mounted image
python Tools/PersistenceHunter/persistencehunter.py --reg run.reg --task-xml task.xml
```

Covers cron, systemd units in `/etc` and user directories, launch agents and
daemons, shell profiles, `rc.local`, `ld.so.preload`, Windows run and Winlogon
keys (`reg export`) and scheduled tasks (`schtasks /query /tn NAME /xml`).

With `--root`, links leading outside the root are reported and not followed; that
includes absolute links inside a mounted image. Ordinary entries are `info`, so
review those too: a plain-looking command can still be malicious.
