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

With `--root`, links are followed as the imaged system would follow them: an
absolute target starts at the root, so your own files are never read. A link
whose target is not in the image is reported as `broken-link`. Ordinary entries
are `info`, so review those too: a plain-looking command can still be malicious.
